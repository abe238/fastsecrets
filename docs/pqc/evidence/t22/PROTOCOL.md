# T22 on the M5: the confirmation protocol

Written on 2026-12-07, after the first recorded run and before any other run. This file is
committed before the runs it describes, so the rule below cannot be fitted to their results.

## Why a protocol

The first recorded run (`timing-m5-2026-12-07.txt`) did not pass. Comparison (a), one fixed
valid ciphertext against random valid ones, reached max |t| = 4.618 against a threshold of
4.5. Comparison (b), valid against mutated ciphertexts, reached 2.840.

That run stays in the record as a failed reading. It is not called noise:

- The Mac was busy during it (load average 6 at the start, 20 at the end). The two classes
  are measured in random interleaved order, so load adds the same scatter to both. Load makes
  the test less sensitive. It does not push |t| up.
- 4.618 is the largest of 101 tests on the same data (the raw set and 100 crops). Under a
  true "no difference", one run of one comparison passes 4.5 by chance less than once in a
  thousand times. That is rare, and it is not impossible.

So one of two things is true: a rare fluctuation, or a small real difference. More
measurements tell them apart, because the t value of a real difference grows with the
square root of the count. A difference that gives 4.6 at 1,000,000 measurements gives about
14.6 at 10,000,000. A fluctuation stays inside the threshold.

## What changes before the confirmation

One thing, stated here because timing belongs to the compiled code. The first run used this
crate's own release profile, which lacked two settings of the reader's profile
(`panic = "abort"`, `strip = true`). The profile is now the same as the reader's. The
features of `ml-kem` already matched (`alloc`, `hazmat`, `zeroize`, checked with
`cargo tree -e features -i ml-kem` on both sides). The harness source, its constants, its
cropping and its threshold are unchanged.

## The runs

All with `record-timing.sh`, the same binary, one after the other, with no build and no
other work of ours on the Mac:

1. Five runs at the default count (1,000,000 measurements per comparison). Each run draws a
   new key and a new fixed ciphertext. Files `timing-m5-2026-12-07-confirm-1.txt` to `-5`.
2. One run at 10,000,000 measurements per comparison. File
   `timing-m5-2026-12-07-confirm-10m.txt`.

Each file records the positive control first. A control that does not see its leak voids
that file and stops the series.

## The rule

- **Pass:** every one of the six runs is below 4.5 in both comparisons, and each began and
  ended with a 1-minute load average of at most 9 (half of this Mac's 18 cores).
- **A run that is below 4.5 but over the load ceiling** does not count toward a pass. It is
  kept, named in the summary, and that run is repeated when the Mac is calmer.
- **Any run at or above 4.5 in either comparison, at any load:** the finding stands. T22 on
  the M5 is a failure, and the next step is diagnosis, not another run. First things to
  look at: which crop and which direction, whether the same sign shows in every run, and
  whether Apple's data-independent-timing mode changes it.
- No run is dropped. Every file stays in this folder, the first one included.

With six runs, two comparisons each and 101 tests per comparison, a true "no difference"
still trips this rule about once in a hundred series at most (an upper bound that treats
the 101 tests as independent, which they are not). That is the price of not excusing a real
result, and it is accepted.

## Still owed after this

The same series on a Linux machine. If the M5 result repeats, the Linux run shows whether
the cause is in the code (it shows on both) or in the hardware (it shows on one).
