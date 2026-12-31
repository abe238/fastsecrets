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

**Apple M5 Pro:** to be added.

### The choice of ML-KEM code

Three programs, the same except for the ML-KEM-768 code behind `src/pq/hybrid.rs`: the `ml-kem`
crate 0.3.8, an implementation written for this project (commit 5b9d283, not shipped), and
AWS-LC (`aws-lc-sys` 0.47.0). The arithmetic alone, median microseconds:

| | Prepare the key, Linux | Open one entry, Linux | Prepare the key, M5 Pro | Open one entry, M5 Pro |
|---|---|---|---|---|
| `ml-kem` 0.3.8 | 13.0 | 10.0 | 7.0 | 4.9 |
| Written for this project | 26.3 | 25.7 | 11.4 | 6.8 |
| AWS-LC | 13.3 | 17.9 | 5.3 | 7.4 |

A whole read on the M5 took the same time with the first two, within 0.03 ms, and 0.08 to
0.10 ms more with AWS-LC, which also doubled the size of the program.

## Timing (T22)

`crates/assurance/src/bin/timing.rs` on `ml-kem` 0.3.8: (a) one fixed valid ciphertext against
random valid ones, (b) valid against damaged ones. The control, a compare that leaks on
purpose, runs first each time.

The rule, written before these runs and the one 0.3.4 was held to on the M5: five runs at
1,000,000 and two at 10,000,000 measurements per comparison, with the timing mode on where the
machine has it. It passes when every run is below 4.5 in both comparisons, began and ended with
a 1-minute load of at most 9, and caught its control. A run over the load limit is kept and
repeated. Any run at or above 4.5 is a failure and stops the release.

Results: to be added.

## Right answers and secret flow

- Linux: `cargo test`, and `cargo check` with Rust 1.89.
- `crates/assurance`: the NIST ACVP and Wycheproof cases for ML-KEM-768, and 1,000 random keys
  each way against `aws-lc-rs`.
- `crates/core/tests/hybrid.rs`: the same answer as `age::pq::Identity` on good, damaged and
  malformed entries and on key lines.
- `crates/assurance/secret-flow.sh`: four x86-64 builds, only the public matrix sampling is
  reported, every control is caught.
