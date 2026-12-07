# Spike: a full post-quantum chip read, timed

Date: 2026-12-07. Evidence for `docs/pqc/plan-v4.md`, section 3.1.

This is scratch code. It is not product code, the product's build never compiles it, and
nothing here was merged into `src/`. It is kept for two reasons: so the numbers in the plan
can be checked, and as a working reference for the builder of the chip key (W4b).

## Read this before running anything

**A run makes throwaway keys in the Secure Enclave of the Mac it runs on.** Run it only with
the machine owner's say-so (`AGENTS.md`).

- Each run of `bench.py` starts the key maker once. That makes one P-256 chip key, one
  ML-KEM-768 chip key and one software P-256 key.
- The runs behind these results made 14 chip keys and 6 software keys in seven runs. The
  parts timing the day before made 4 more chip keys (plan-v4.md, 3.1).
- The keys have no user-presence flag, so no prompt appears.
- Their wrapped forms exist only in the memory of the harness and in pipes between its
  child programs. Nothing is written to disk and no keychain item is made.
- No real store and no real key file is opened. Every program is pointed at a folder the
  harness creates and deletes.
- When the harness exits, no copy of a wrapped key is left. A chip key without its wrapped
  form can never be used again.

## What the spike is

A copy of the product at commit `93f77bb` (the reader is 0.6.0), patched by `patch.py` so that its reader can
open a store file encrypted to a post-quantum chip recipient (`age1tagpq1`, entry type
`mlkem768p256tagv2`). The read path is the product's own: key file parse, index, header
parse, payload, value printed. Only the step that opens the chip entry is new
(`rust/pqtag.rs`). That step can reach the chip in ten ways, chosen by an environment
variable, so that designs can be timed against each other in one run.

| File | What it is |
|---|---|
| `patch.py` | Patches a scratch copy of the product: one dependency (`sha3`), the PQ chip identity in `keyfile.rs`, one more identity in `decrypt.rs`, one HPKE function made reusable in `p256tag.rs` |
| `rust/pqtag.rs` | The new identity. Finds the entry by its tag, gets the two shared secrets from the chip through the chosen backend, joins them (SHA3-256) and opens the entry (HPKE base mode) |
| `rust/mkstore.rs` | Writes a one-line test store (`DEMO_TOKEN=dummy-value-not-a-secret`) for a given recipient, with the `age` crate |
| `swift/core.swift` | The two chip steps with CryptoKit: ML-KEM-768 unwrap and P-256 key agreement, each alone, both in turn, or both at once |
| `swift/helper/main.swift` | A helper program started for one read: request on standard input, answer on standard output |
| `swift/cabi.swift` | The same steps as a library that the reader loads into its own process |
| `swift/daemon/main.swift` | A helper that stays running and answers on a Unix socket in the run folder |
| `swift/keymaker/main.swift` | Makes the throwaway keys and prints their wrapped forms and public halves to standard output |
| `swift/probe/main.swift` | Times the chip steps inside one process, and checks both against a software computation |
| `bench.py` | The harness: makes the keys, builds the key files in memory, writes the test stores, checks one round trip per design, then times fresh-process reads |

## Backends

| Name | Where the two chip steps run |
|---|---|
| `helper-both`, `helper-both-par` | A helper program started for this read does both, in turn or at once |
| `helper-kem` | The helper does ML-KEM. The reader does P-256 itself, through the product's existing Security.framework code, while the helper starts |
| `dylib-seq`, `dylib-par` | A Swift library loaded into the reader does ML-KEM. The reader does P-256, after it or at the same time |
| `dylib-all`, `dylib-all-par` | The library does both |
| `daemon-both`, `daemon-both-par` | A helper that stays running does both |
| `daemon-kem` | The running helper does ML-KEM while the reader does P-256 |

"Default" and "on demand" name the product's two existing builds: with Security.framework
and CoreFoundation linked at launch (the default feature `prelink-frameworks`), or loaded
the first time a chip key is used (`--no-default-features`). "Library linked" is a third
build of the spike with the Swift library as a launch-time dependency.

## Build, as it was run

Needs Xcode with the macOS 26 SDK or later and the Rust toolchain the product uses. `$S` is
an empty scratch folder outside the repository.

```bash
git archive 93f77bb | tar -x -C $S/fs-head         # the product, unpatched (baselines)
git archive 93f77bb | tar -x -C $S/fs              # the product, to be patched
cp rust/pqtag.rs $S/fs/src/pqtag.rs
mkdir -p $S/fs/src/bin && cp rust/mkstore.rs $S/fs/src/bin/mkstore.rs
python3 patch.py $S/fs

T=(-O -swift-version 5 -target arm64-apple-macos26.0)
swiftc $T swift/core.swift swift/helper/main.swift -o $S/bin/pqchip-helper
swiftc $T swift/core.swift swift/daemon/main.swift -o $S/bin/pqchip-daemon
swiftc $T swift/core.swift swift/probe/main.swift -o $S/bin/probe
swiftc $T swift/keymaker/main.swift -o $S/bin/keymaker
swiftc $T -emit-library swift/core.swift swift/cabi.swift -o $S/bin/libpqchip.dylib

# In $S/fs-head: the two baseline builds.
CARGO_TARGET_DIR=$S/target-head cargo build --release                        # bin/fastsecrets-head
CARGO_TARGET_DIR=$S/target-head cargo build --release --no-default-features  # bin/fastsecrets-head-ondemand
# In $S/fs: the three spike builds, and mkstore.
CARGO_TARGET_DIR=$S/target cargo build --release                             # bin/fastsecrets-spike, bin/mkstore
CARGO_TARGET_DIR=$S/target cargo build --release --no-default-features       # bin/fastsecrets-spike-ondemand
CARGO_TARGET_DIR=$S/target cargo rustc --release --bin fastsecrets -- \
  -C link-arg=-L$S/bin -C link-arg=-lpqchip                                  # bin/fastsecrets-spike-linked
```

Each binary is copied to `$S/bin` under the name in the comment after its build.

Checked before the scratch folder was deleted: these steps, run on the files in this folder,
give the source tree that was measured. `diff -r` showed one difference, `Cargo.lock`, which
the build changes when it adds `sha3` as a direct dependency (the lock file already had it,
at 0.12.0, for the pinned crates).

## Run

```bash
python3 bench.py $S <repo>/tests/fixtures 300 --shell-env          # the full table
python3 bench.py $S <repo>/tests/fixtures 20 --idle --shell-env    # reads 2 seconds apart
```

- Every read is a fresh process (`posix_spawn`), with the key file sent over standard input
  (`AGE_KEY=/dev/stdin`), so no key file is on disk.
- Designs are interleaved in six rounds, so a busy minute hits every row alike.
- "Warm" keeps the reader's scope index between reads. "Cold" deletes it before every read.
  Neither is a first read after the machine sat idle: `--idle` is the closest to that.
- `--shell-env` gives each read the variable `__CF_USER_TEXT_ENCODING`. The shell this work
  ran in carries it. Without it CoreFoundation starts more slowly, and every program that
  loads CoreFoundation at launch is 1 to 2 ms slower. The first runs were made without it
  and are kept as the `-minimal-env` files. Whether SSH sessions and background jobs carry
  the variable was not checked. Where it is missing, the `-minimal-env` numbers are the real
  ones.
- `--idle --idle-focus --shuffle` times six rows with 2 seconds of rest before every read
  and a new row order each round.

## Results

M5 Pro, macOS 27.2.1 (build 26B131), 2026-12-07. The Mac was busy with other work during
every run (load average 5 to 9). No quiet run was possible. Medians in ms, with the 5th to
95th percentile. Warm, 300 reads per row, 0 failed reads, 37 of 37 round trips correct.

| Read, back to back | Default build | On-demand build |
|---|---|---|
| File key, post-quantum (0.6.0) | 4.88 (3.91 to 6.21) | 2.96 (2.42 to 3.76) |
| Chip key of today, classic P-256 (0.6.0) | 11.58 (10.61 to 12.88) | 12.59 (11.40 to 13.77) |
| PQ chip, `helper-both` | 18.50 (17.16 to 19.97) | 16.41 (14.98 to 18.53) |
| PQ chip, `helper-both-par` | 17.40 (16.03 to 18.99) | 15.80 (14.73 to 17.24) |
| PQ chip, `helper-kem` | 14.42 (13.45 to 16.24) | 15.26 (14.41 to 16.40) |
| PQ chip, `dylib-seq` | 15.25 (13.85 to 17.12) | 15.95 (14.75 to 17.11) |
| PQ chip, `dylib-par` | 14.11 (12.84 to 15.50) | 14.40 (13.32 to 16.12) |
| PQ chip, `dylib-all` | 15.49 (13.83 to 17.27) | 15.80 (14.65 to 17.25) |
| PQ chip, `dylib-all-par` | 14.53 (12.91 to 15.95) | 15.15 (14.03 to 17.06) |
| PQ chip, `daemon-both` | 12.29 (11.18 to 13.83) | 10.26 (9.60 to 11.03) |
| PQ chip, `daemon-both-par` | 12.19 (11.14 to 13.63) | 10.11 (9.31 to 10.92) |
| PQ chip, `daemon-kem` | 11.91 (10.99 to 13.25) | 13.05 (11.76 to 14.74) |
| P-256 half in the key file, `helper-kem` | 14.28 (12.27 to 16.66) | 11.78 (10.06 to 15.10) |
| P-256 half in the key file, `dylib-par` | 10.60 (8.83 to 12.67) | 11.12 (9.77 to 13.23) |
| P-256 half in the key file, `daemon-kem` | 7.41 (6.29 to 10.44) | 5.36 (4.63 to 6.34) |

With the Swift library linked at launch: `dylib-par` 14.18, `dylib-all-par` 14.37. No gain
over loading it on demand.

| Start of a program, no read | Median |
|---|---|
| Empty program (`/usr/bin/true`) | 1.04 |
| Helper, no chip call | 3.66 |
| Reader, 0.6.0 default build | 4.35 |
| Reader, 0.6.0 on-demand build | 2.50 |

| Chip steps inside one running program | Keys loaded each time | Keys kept |
|---|---|---|
| ML-KEM-768 unwrap | 2.27 | 1.89 |
| P-256 key agreement | 4.77 | 4.66 |
| Both, in turn | 7.24 | 6.61 |
| Both, at once | 6.90 | 6.52 |

| Read after 2 seconds of rest, 40 reads per row, row order shuffled | Median (5th to 95th) |
|---|---|
| File key, post-quantum (0.6.0), default build | 7.91 (4.84 to 9.24) |
| Chip key of today (0.6.0), default build | 21.28 (17.37 to 23.43) |
| Chip key of today (0.6.0), on-demand build | 22.54 (19.88 to 24.62) |
| PQ chip, `helper-kem`, default build | 24.31 (20.97 to 26.63) |
| PQ chip, `helper-kem`, on-demand build | 25.34 (21.17 to 28.41) |
| PQ chip, `daemon-both`, on-demand build | 19.05 (16.64 to 20.40) |

That run is `results-idle-shuffled-shellenv.txt`. The load average was 17 during it. The
rest costs every chip read 9 to 10 ms. The gap between `helper-kem` and today's chip read
is 3.0 ms (default build) and 2.8 ms (on-demand build), about the same as back to back.

Two earlier after-rest runs, 20 reads per row in a fixed order, are kept as
`results-idle-shellenv.txt` and `results-idle-minimal-env.txt`. They scatter more: the same
gap comes out between 2.3 and 8.4 ms there.

Cross-check (`results-crosscheck.txt`): the repo's own `tests/harness/bench.sh` on the
post-quantum file key gives 6.41 ms for the installed 0.6.0, 6.21 ms for the fresh default
build and 4.44 ms for the on-demand build. Its floor (`/usr/bin/true`) is 2.5 to 2.8 ms
against 1.04 ms here, so its numbers run about 1.5 ms above this harness's. A bare C program
with the two Apple libraries linked at launch starts in 5.05 ms against 1.66 ms for an empty
one, in an empty environment.

Cold reads (index deleted before each read) are in the result files. They ran at a higher
load (9.1) and came out 1 to 2 ms above warm in most rows.

## What the spike does not show

- No round trip with stock age 1.4.0 and `age-plugin-se` 0.3.0. Neither is installed on the
  test Mac, and nothing was installed for this spike. The store files were written with the
  pinned `age` crate (0.13.0).
- The key file for a PQ chip key follows the product's own reading of the plugin's format
  (`is_pq_handle` in `src/keyfile.rs`). No key file made by plugin 0.3.0 was read.
- The ML-KEM public half the chip holds is not compared with the key file. The P-256 half is.
- "Cold" means the scope index was deleted. It is not a first read after the Mac sat idle.
  The 2-second rest is the only idle case measured.
- The helper that stays running was timed only while hot, with its keys already loaded.
  Its start, its idle exit and its behavior across an update were not built.
- One Mac, one scope, one recipient, a one-line store. No quiet-machine run.
- A chip read through the repo's `bench.sh` was not run: that script needs the key file on
  disk, and the spike keeps it in memory.
