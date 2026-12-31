# Evidence for 1.1.0

What was run on the new reading code (`src/pq/mlkem.rs`, `src/pq/hybrid.rs`), 2026-12-31.
Old is 1.0.1 (on the Mac, `main` at a1c6009, 1.0.1 plus one small fix in the chip helper's
server); new is 2316321, the code of 1.1.0 before its version number. All keys and stores
were made up for the runs. Every pair of programs printed the same value.

## Speed

Median time of one `fastsecrets get`, a new process each time, start-up included, with a key
file. A read with a Mac chip key does not go through this code.

**Apple M5 Pro, macOS 27.3.** 1,500 pairs per case, switching programs on every call, load
about 3 to 5. An empty program takes 1.50 ms. Old against a copy of itself: within 0.01 ms.

| Case | Old | New | Change |
|---|---|---|---|
| One scope, one name | 2.479 ms | 2.403 ms | -3.1% |
| One scope, no index yet | 2.759 ms | 2.680 ms | -2.9% |
| Five scopes, one name | 2.518 ms | 2.450 ms | -2.7% |
| Five scopes, no index yet | 3.109 ms | 2.817 ms | -9.4% |
| Five names, one from each scope | 2.927 ms | 2.631 ms | -10.1% |
| One 1.2 MB scope | 7.977 ms | 7.052 ms | -11.6% |

Instructions per call (`/usr/bin/time -l`, medians of 200 calls) fell by 7.3% to 22.5% in the
same cases; the control moved by 0.1%.

**Linux, x86-64 cloud virtual machine** (Intel Xeon at 2.1 GHz, static musl build for any
x86-64). Two runs of 3,000 reads per cell, 600 for the large store; the slower median of the
new program's two is shown, with the old one's from the same run.

| Case | Old | New | Change |
|---|---|---|---|
| One scope | 1.000 ms | 0.716 ms | -28% |
| Five scopes | 2.291 ms | 1.354 ms | -41% |
| One 1.2 MB scope | 15.35 ms | 3.61 ms | -76% |

## Timing (T22)

`crates/assurance/src/bin/timing.rs` on `src/pq/mlkem.rs`: (a) one fixed valid ciphertext
against random valid ones, (b) valid against damaged ones. The control, a compare that leaks
on purpose, runs first each time.

First runs, on 2316321. Every control was caught (max |t| above 2,400):

| Machine | Measurements per comparison | (a) max \|t\| | (b) max \|t\| |
|---|---|---|---|
| M5 Pro, timing mode on | 1,000,000 | 1.580 | 3.315 (raw t = -3.315) |
| M5 Pro, timing mode on | 1,000,000 | 2.057 | 1.696 (raw t = -0.548) |
| M5 Pro, timing mode on | 10,000,000 | 1.931 | 2.709 (raw t = 2.709) |
| Linux VM above, no such mode | 1,000,000 | 2.880 | 2.542 (raw t = 1.709) |

After the review one more `black_box` went into the last step of the decapsulation, so the
series is run on the final code. The rule, written before those runs and the one the `ml-kem`
crate was held to on the M5: five runs at 1,000,000 and two at 10,000,000 measurements per
comparison, with the mode on. It passes when every run is below 4.5 in both comparisons, began
and ended with a 1-minute load of at most 9, and caught its control. A run over the load limit
is kept and repeated. Any run at or above 4.5 is a failure and stops the release.

Results of the series: to be added when it has run.

## Right answers and secret flow

- `scripts/check-local.sh` on the M5: 14 of 14 steps, with stock age 1.4.0 and 1.3.2.
- Linux: `cargo test`, 22 bash test files (not the clipboard and keychain ones),
  `differential.sh` 178 of 178, `install-local.sh` 95 of 95.
- `crates/assurance`: the NIST ACVP and Wycheproof cases for key generation from a seed (125)
  and decapsulation (174), and 1,000 random keys against `ml-kem` and `aws-lc-rs`.
- `crates/core/tests/hybrid.rs`: the same answer as `age::pq::Identity` on good, damaged and
  malformed entries and on key lines.
- `crates/assurance/secret-flow.sh`: four x86-64 builds, only the public matrix sampling is
  reported, every control is caught.
