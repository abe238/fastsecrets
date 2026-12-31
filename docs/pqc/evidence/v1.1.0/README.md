# Evidence for 1.1.0

What was run on the new reading code, 2026-12-31: `src/pq/hybrid.rs`, which prepares a file key
once and keeps it, over the `ml-kem` crate 0.3.8. Old is 1.0.1 (on the Mac, `main` at a1c6009,
1.0.1 plus one small fix in the chip helper's server), which prepares the key again for every
entry, over `ml-kem` 0.3.4. All keys and stores were made up for the runs. Every pair of
programs printed the same value.

## Speed

Median time of one `fastsecrets get`, a new process each time, start-up included, with a key
file. A read with a Mac chip key does not go through this code.

**Linux, x86-64 cloud virtual machine** (Intel Xeon at 2.1 GHz, static musl build for any
x86-64). Two runs of 3,000 reads per cell, 600 for the large store; the slower median of the
new program's two is shown, with the old one's from the same run.

| Case | Old | New | Change |
|---|---|---|---|
| One scope | 0.982 ms | 0.721 ms | -27% |
| Five scopes | 2.342 ms | 1.246 ms | -47% |
| One 1.2 MB scope | 15.85 ms | 3.97 ms | -75% |

**Apple M5 Pro, macOS 27.3.** 1,500 rounds per case, all programs once per round in random
order, load 4.0 to 5.3. An empty program takes 1.65 ms. Old against a copy of itself: within
0.014 ms. The difference is the paired one, with its 95% range.

| Case | Old | New | Difference | Instructions |
|---|---|---|---|---|
| One scope | 3.039 ms | 2.962 ms | -0.074 ms (-0.089 to -0.055) | -8.3% |
| One scope, no index yet | 3.045 ms | 2.959 ms | -0.082 ms (-0.097 to -0.068) | -7.8% |
| Five scopes, one name | 3.038 ms | 2.959 ms | -0.081 ms (-0.095 to -0.061) | -7.8% |
| Five scopes, one name, no index yet | 3.636 ms | 3.310 ms | -0.317 ms (-0.337 to -0.301) | -22.1% |
| Five names, one from each scope | 3.353 ms | 3.042 ms | -0.324 ms (-0.342 to -0.309) | -23.3% |
| One 1.2 MB scope | 8.678 ms | 7.668 ms | -0.994 ms (-1.020 to -0.977) | -21.6% |

Every round of the Mac runs: `race-m5-2026-12-31.csv`.

### The choice of ML-KEM code

Three programs, the same except for the ML-KEM-768 code behind `src/pq/hybrid.rs`: the `ml-kem`
crate 0.3.8, an implementation written for this project (commit 5b9d283, not shipped), and
AWS-LC (`aws-lc-sys` 0.47.0). The arithmetic alone, median microseconds:

| | Prepare the key, Linux | Open one entry, Linux | Prepare the key, M5 Pro | Open one entry, M5 Pro |
|---|---|---|---|---|
| `ml-kem` 0.3.8 | 13.0 | 10.0 | 7.0 | 4.9 |
| Written for this project | 26.3 | 25.7 | 11.4 | 6.8 |
| AWS-LC | 13.3 | 17.9 | 5.3 | 7.4 |

A whole read on the M5, in the runs of the table above, took 0.00 to 0.03 ms less with `ml-kem`
than with the code written for this project. With AWS-LC it took 0.08 to 0.10 ms more than with
`ml-kem`, in an earlier run on a busy M5, and the program was twice as large.

## Timing (T22)

`crates/assurance/src/bin/timing.rs` on `ml-kem` 0.3.8: (a) one fixed valid ciphertext against
random valid ones, (b) valid against damaged ones. The control, a compare that leaks on
purpose, runs first each time.

The rule, written before these runs and the one 0.3.4 was held to on the M5: five runs at
1,000,000 and two at 10,000,000 measurements per comparison, with the timing mode on where the
machine has it. It passes when every run is below 4.5 in both comparisons, began and ended with
a 1-minute load of at most 9, and caught its control. A run over the load limit is kept and
repeated. Any run at or above 4.5 is a failure and stops the release.

Every counted run passed, and every control was caught. Max |t|, with the uncropped t in brackets:

| Machine | Measurements per comparison | Load at start, end | (a) | (b) |
|---|---|---|---|---|
| M5 Pro, timing mode on | 1,000,000, over the load limit, not counted | 8.91, 10.70 | 2.655 (1.605) | 2.117 (-1.947) |
| M5 Pro, timing mode on | 1,000,000, the repeat | 8.73, 7.75 | 2.348 (0.188) | 1.810 (1.566) |
| M5 Pro, timing mode on | 1,000,000 | 7.75, 7.37 | 2.527 (0.098) | 1.755 (-1.534) |
| M5 Pro, timing mode on | 1,000,000 | 7.37, 6.79 | 2.364 (-0.552) | 1.589 (0.211) |
| M5 Pro, timing mode on | 1,000,000 | 6.79, 6.15 | 2.385 (-1.270) | 2.450 (0.935) |
| M5 Pro, timing mode on | 1,000,000 | 6.15, 5.75 | 2.669 (1.563) | 2.135 (-2.135) |
| M5 Pro, timing mode on | 10,000,000 | 5.75, 4.29 | 2.140 (1.277) | 1.503 (-0.947) |
| M5 Pro, timing mode on | 10,000,000 | 4.29, 3.60 | 2.572 (-0.093) | 1.520 (-0.393) |
| Linux VM above, no such mode | 1,000,000 | 0.74, 0.85 | 1.623 (0.200) | 3.000 (0.045) |
| Linux VM above, no such mode | 1,000,000 | 0.85, 0.91 | 2.302 (1.448) | 2.678 (1.594) |
| Linux VM above, no such mode | 1,000,000 | 0.91, 0.95 | 1.079 (-0.061) | 2.749 (1.089) |
| Linux VM above, no such mode | 1,000,000 | 0.95, 0.97 | 1.921 (-0.131) | 1.661 (0.902) |
| Linux VM above, no such mode | 1,000,000 | 0.97, 0.98 | 3.541 (-1.091) | 2.398 (0.760) |
| Linux VM above, no such mode | 10,000,000 | 0.98, 1.00 | 1.446 (-0.462) | 2.666 (-0.098) |
| Linux VM above, no such mode | 10,000,000 | 1.00, 1.00 | 1.512 (0.004) | 1.225 (-0.606) |

In an earlier series the same day every run passed too (seven counted on the M5; six on Linux,
one long run short). It is replaced because its hash crates were built without the `zeroize` feature the shipped program
turns on. The raw outputs of the runs in the table are next to this file.

A pass means that no leak was detected with this many measurements on these two machines.

## Right answers and secret flow

- M5 Pro: `scripts/check-local.sh --chip-keys`, 16 of 16 steps, with stock age 1.4.0 and 1.3.2 and
  the real chip (throwaway keys).
- Linux: `cargo test`, `cargo check` with Rust 1.89, 22 bash test files (not the clipboard and
  keychain ones), `differential.sh` 178 of 178, `install-local.sh` 95 of 95.
- `crates/assurance`: the NIST ACVP and Wycheproof cases for ML-KEM-768, and 1,000 random keys
  each way against `aws-lc-rs`.
- `crates/core/tests/hybrid.rs`: the same answer as `age::pq::Identity` on good, damaged and
  malformed entries and on key lines.
- `crates/assurance/secret-flow.sh`: four x86-64 builds, only the public matrix sampling is
  reported, every control is caught. Valgrind has no AVX-512, so this covers the crate's AVX2
  code; the timing runs on Linux used what the processor offers.
