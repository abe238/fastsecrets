# fastsecrets-assurance

Release gates for the ML-KEM-768 code in fastsecrets. There are two pieces: the reader's own
decapsulation, `src/pq/mlkem.rs` (since 1.1.0), and the `ml-kem` crate 0.3.4 that `age` 0.13.0
uses, which makes the keys and writes the files. Neither has had an outside audit, so these
tests check both from the outside (plan section 2.8, decision D18, tests T20 to T22).
`src/pq/mlkem.rs` is compiled in here by path: it is the same file the reader ships.

This folder is a workspace of its own with its own `Cargo.lock`, so the C build of
`aws-lc-rs` never enters the main build. It is not published.

## Commands

Run from the repository root. `aws-lc-rs` builds C code, so a C compiler must be present.

```sh
# Pin check, known answers, cross-check, swap-check evidence
cargo test --locked --manifest-path crates/assurance/Cargo.toml -- --nocapture

# Timing (T22): build in release, run the positive control, then the real run
cargo build --locked --release --manifest-path crates/assurance/Cargo.toml --bin timing
crates/assurance/target/release/timing --control
crates/assurance/target/release/timing
# For comparison only: the same run with the timing mode off, or on the ml-kem crate
crates/assurance/target/release/timing --no-timing-mode
crates/assurance/target/release/timing --crate

# Secret flow: Linux on x86-64, with valgrind
crates/assurance/secret-flow.sh
```

The real run measures with the processor's data-independent-timing mode (DIT) switched on
for the measuring thread where the machine has it (Apple silicon under macOS, and arm64
Linux where the kernel reports `HWCAP_DIT`), through the core's own switch
(`src/pq/timing.rs`, compiled into the program), as the core runs its secret-key work. The
bit is read back before and after every batch, and one output line says whether the mode
was on, off, or not available on the machine. The control always runs with it off.

The timing run takes a few minutes on an Apple M5 Pro. It exits 0 below the threshold, 1 at
or above it, 2 on bad usage, 3 if its deadline (`--deadline-secs`, default 3600) passes
first and 4 if the timing mode does not read back as required. Run nothing else heavy at the
same time. Record a run with
`crates/assurance/record-timing.sh results/timing-<machine>-<date>.txt`, which writes the
date, chip, OS version, rustc version and commit at the top, runs the control first, and
prints the run's timing mode line when it ends.
`results/PROTOCOL.md` holds the rule for reading a series of runs. It was written after the
first recorded run did not pass, and before any other run.

## What each test proves, and what it does not

| Test | Proves | Does not prove |
|---|---|---|
| `tests/pin.rs` | This crate's lock and the root `Cargo.lock` name the same `ml-kem` 0.3.4 (same checksum) and the same versions and checksums of the crates its math runs through (`module-lattice`, `hybrid-array`, `sha3`, `keccak`, `ctutils` and the rest of `PINNED_CRATES` in `src/lib.rs`). If the reader's pin moves and this one does not, it goes red. The features match the reader's build (`zeroize`, `hazmat`) by hand, not by test | That the root build compiles those crates with the same flags or profile |
| `tests/known_answers.rs` (T20) | The pinned `ml-kem` gives the exact NIST ACVP and Wycheproof answers for ML-KEM-768: key generation from a seed, encapsulation with fixed randomness, decapsulation (including implicit rejection), and the FIPS 203 input checks on both key forms. Every case runs or is skipped with a printed reason, and each file must run the stated number of cases. Each vector file's SHA-256 is checked first | Anything about ML-KEM-512 or 1024, X-Wing, HPKE or the age stanza format. Fixed vectors cannot cover every input |
| `tests/cross_check.rs` (T21, ML-KEM half) | On 1,000 random keys each way, `ml-kem` and `aws-lc-rs` (AWS-LC's C code) agree: one makes the key, the other wraps, the first unwraps. With the same key on both sides, a ciphertext with one bit flipped gives the same implicit-rejection secret on both, and it is not the real secret | That the two share no common mistake in the standard itself. The round trip with stock Go age (the other half of T21) is not here |
| `own_agrees` and `own_expanded_agrees` in `tests/known_answers.rs`, `own_code_agrees_with_both` in `tests/cross_check.rs` | The reader's own code gives the NIST and Wycheproof answers for key generation from a seed (125 cases) and for decapsulation (174 cases, implicit rejection included), and on 1,000 random keys the same public key and the same shared secret as `ml-kem` and `aws-lc-rs`, for good ciphertexts and four kinds of bad ones | The input checks on an expanded key and on a public key, and encapsulation: the reader takes only a seed and never encapsulates to a key it was given |
| `secret-flow.sh` | With the whole seed marked as undefined, valgrind's memcheck reports, for one key and one ciphertext it did not make, no branch and no memory address in key expansion or decapsulation that depends on it, except in the sampling of the public matrix, in four x86-64 builds. A control compare is reported each time | Anything on arm64, about `src/pq/hybrid.rs` or the key parser, or about instructions whose own time depends on their data (the timing run covers that side) |
| `aws_lc_refuses_the_seed_form` | The evidence for `SWAP-CHECK.md`: `aws-lc-rs` takes the 2400-byte expanded key, not the 64-byte seed | - |
| `src/bin/timing.rs` (T22) | It measures the reader's own code; the readings of 2026-12-07 below are of the `ml-kem` crate, now `--crate`. A passing run (max \|t\| < 4.5 over 1,000,000 measurements per comparison, dudect style) means that, with one fixed key, decapsulation time shows no detectable dependence on (a) which valid ciphertext it gets and (b) whether the ciphertext is valid or takes implicit rejection. `--control` shows the harness does see a leak in a deliberately early-exit compare. The recorded run of 2026-12-07 did not pass: (a) max \|t\| = 4.618, (b) 2.840. The confirmation series of the same day failed too: at 10,000,000 measurements (a) reached 6.359 while (b) stayed at 1.961. Those runs were made without the timing mode. In both diagnosis runs (`results/DIAGNOSIS-READINGS-m5-2026-12-07.md`), comparison (a) showed a difference with the mode off and none with it on; the runs did not pin down why. The recorded test now measures with the mode on where the machine has it, and the series with the mode on passed (`docs/pqc/evidence/t22/`). Runs of the reader's own code: `docs/pqc/evidence/v1.1.0/` | Constant time in general. It is a statistical test on one machine, one build and one compiler; a leak smaller than the timer's noise, or one in another code path (key generation, encapsulation) or on other hardware, can pass. A run with the timing mode on says nothing about a machine without it (Intel, AMD, arm64 without the feature). The dudect second-order test is not run |

## Files

- `vectors/`: the upstream vector files, unchanged, and `SOURCES.md` (URL, commit, size,
  SHA-256 of each).
- `SWAP-CHECK.md`: whether `aws-lc-rs` could be a second backend for age post-quantum keys.
- `results/`: recorded timing runs. `results/DIAGNOSIS.md` is the rule for the diagnosis runs
  of the failed M5 series (`diagnose-timing.sh OUT arms 10000000`); a diagnosis run is not a
  T22 reading.
