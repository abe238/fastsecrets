# T22 on the M5: the diagnosis runs, read by the rule in `DIAGNOSIS.md`

The rule was committed (`33aaa3c`) before the first run started. This file only applies it.
One section per run, added when the run ends. T22 on the M5 stays recorded as failed.

## Run 1: `diagnose-m5-2026-12-07-arms-1.txt`

Started 10:28 UTC, ended 11:29 UTC. Binary checked against the SHA-256 in `DIAGNOSIS.md`
before the start. 1-minute load 3.03 at the start and 4.03 at the end, so the run counts.
The 5-minute and 15-minute loads at the end were 6.40 and 7.06: other programs of the owner
were busy on the Mac during the run. The positive control saw its leak. Nothing else of ours ran on the Mac during the run: file
reads, file edits and status messages only.

| Arm | max \|t\| | Where | Sign there | Reading |
|---|---|---|---|---|
| `RR` (random against random) | 2.749 | crop 2 | | clean |
| `FF` (`A` against `B`) | **10.997** | crop 7 | negative | **shows a difference** |
| `FR` (`A` against random) | **5.567** | crop 12 | negative (`A` faster) | **shows a difference** |
| `FR+dit` (`A` against random, timing mode on) | 1.340 | crop 36 | | clean |

By the rule, in its order:

1. `RR` is clean, and its eight predecessor values stay inside 4.5 (the largest is 2.138).
   The harness is sound in this run.
2. **`FF` shows a difference. That is cause 1:** the time of the decapsulation depends on
   which ciphertext it is given. With two fixed ciphertexts both classes repeat equally
   often, so repetition cannot explain it.
3. `FR` shows a difference too, so `FR+dit` can be read.
4. One `FR` draw so far with this binary. Its sign is negative.
5. The predecessor split shows nothing. `FR`, class 0: -0.713, -1.247, -1.130, -1.108.
   `FF`: no value beyond 1.921. There is no sign of repetition.
6. **`FR+dit` is clean** in this run, where `FR` shows a difference. In this run Apple's
   data-independent-timing mode removes the difference. The rule asks for that in every run
   where `FR` shows one, so run 2 has to agree before it is the reading.

**Reading after run 1: cause 1, and the timing mode removed it in this run.**

What else the file shows, stated so nobody has to find it later:

- The times fall into several groups (near 31,600 ns, 59,500 ns, 69,000 ns, 82,000 ns and
  94,000 ns), and the mean over everything is about 66,700 ns. In the smoke runs of 100,000
  measurements the mean was about 32,000 ns. So during this long run the measuring thread
  ran at several speeds, most likely on different kinds of cores or in different power
  states. The run took 61 minutes, not the 45 that were estimated.
- The differences sit where a crop's cut falls inside one of those groups: `FF` at crops 6,
  7, 12 and 13 (negative) and at crops 1, 17, 18 and 19 (positive); `FR` at crops 6, 7 and
  12 (negative).
- In `FF` the sign changes from crop to crop: `A` is the faster one in some groups and `B`
  in others. A difference between two ciphertexts that changes with the speed the processor
  runs at fits a processor whose instruction timing depends on the data, which is what the
  timing mode exists to switch off.
- `RR` and `FR+dit` were measured in the same stretches of machine time, batch by batch
  next to `FF` and `FR`, with the same groups of times, and show nothing. So the groups
  alone do not produce a difference.
- With the timing mode on, the fastest group is about 500 ns slower (crop 0 cut at
  32,250 ns against 31,750 ns to 31,792 ns in the other arms).
- Not known from this run: how large the difference is for one operation at one speed (the
  crops mix the groups), whether it shows on a Linux machine, and whether a second draw
  agrees.

What this does and does not mean:

- It is a measurement on one machine with one key and two ciphertexts. It shows that the
  pinned `ml-kem` build, run without the timing mode on this chip, takes a time that
  depends on the ciphertext. It does not show that a key can be recovered from it, and no
  attack was tried.
- The released 0.6.0 reads post-quantum file keys with the same library and does not switch
  the timing mode on, so the same holds for it on Apple silicon.
- The valid-against-rejected comparison of T22 (comparison (b)) is not part of these runs.

## Run 2: `diagnose-m5-2026-12-07-arms-2.txt`

Started 12:12 UTC, ended 12:42 UTC. Binary checked against the SHA-256 in `DIAGNOSIS.md`
before the start. 1-minute load 1.87 at the start and 2.94 at the end, so the run counts.
The positive control saw its leak. Nothing else of ours ran on the Mac during the run: file
reads, file writes and status messages only. A new key and new ciphertexts `A` and `B`, as
the rule asks.

| Arm | max \|t\| | Where | Sign there | Reading |
|---|---|---|---|---|
| `RR` (random against random) | 1.408 | crop 40 | | clean |
| `FF` (`A` against `B`) | 2.409 | crop 25 | | clean |
| `FR` (`A` against random) | **15.035** | crop 20 | negative (`A` faster) | **shows a difference** |
| `FR+dit` (`A` against random, timing mode on) | 2.533 | crop 11 | | clean |

No arm is a near miss. By the rule, in its order:

1. `RR` is clean, and its eight predecessor values stay inside 4.5 (the largest is 1.485).
   The harness is sound in this run, and the split may be read.
2. `FF` is clean in this run. Point 2 of the rule says "in any run", and run 1's `FF`
   showed a difference (10.997), so the reading stays cause 1. This run does not add to it.
3. `FR` shows a difference, so `FR+dit` can be read.
4. Two `FR` draws with this binary now, and both are negative. Two equal signs do not
   separate the causes: cause 2 predicts them, and under cause 1 they happen by chance half
   of the time.
5. The predecessor split does not show the rule's pattern. `FR`, class 0: 1.160, -1.751,
   2.674, 1.533. `FF`: no column has class 0 at or below -4.5. Repetition is not seen
   directly. (`FF` has values beyond 4.5 of another shape. They are under "what else the
   file shows" and count for nothing.)
6. **`FR+dit` is clean** where `FR` shows a difference, as in run 1. In both runs in which
   `FR` showed a difference, Apple's data-independent-timing mode removed it.

**Reading after run 2, by the rule: cause 1, and the timing mode removes it.** The rule's
reading is settled after two runs, so runs 3 and 4 are not made: they could not change the
label (point 2 says "any run"), and the series that follows tests the mode harder.

**What that label rests on, so it is not taken for more than it is:**

- Cause 1 rests on run 1's `FF` arm alone. That run was made while the Mac ran at several
  speeds (see run 1). Run 2 was made on a calm Mac at one speed, and taken by itself it has
  the shape cause 2 predicts: `FR` shows a difference, `FF` does not, and both `FR` draws
  have the same sign. What is missing for cause 2 is the predecessor pattern, which
  appeared in neither run.
- So the two runs agree on the part that decides what is done next, and disagree in shape
  on why. Comparison (a) fails without the timing mode and is clean with it, both times.
  Whether the time depends on the ciphertext's bytes, on how often a ciphertext repeats, or
  on both, was not pinned down on this Mac.
- Nothing flat should be said from these two runs about the `ml-kem` crate or about 0.6.0
  beyond this: comparison (a) of the recorded test fails on this chip without the timing
  mode. No attack was tried and none is claimed.

What else the file shows:

- The times are in one group in every arm (median 31,917 ns with the mode off), unlike run
  1. The run took 30 minutes.
- In `FR` the difference is at or beyond 4.5 in every crop from 4 to 63, always negative:
  `A` is faster than a random ciphertext by 0.9 to 2.7 ns in those crops, and by 4 ns over
  everything (raw t = -3.008, which by itself is below the threshold).
- In `FF`, both ciphertexts are slower right after `A` than right after `B`: class 0 by
  1.45 ns and class 1 by 1.27 ns at crop 10 (t = 8.422 and 7.355), and class 0 by 3.2 ns at
  crop 50 (t = 4.991). The rule's pattern for repetition is the opposite one for class 0
  (each ciphertext faster right after itself), so by the rule this counts for nothing. It
  is stated here as a fact of the file, with no cause named. Run 1's `FF` split had nothing
  beyond 1.921.
- Whether the timing mode removes that effect is not known: there is no `FF` arm with the
  mode on, and the rule adds no other kind of run.
- With the timing mode on, every time is about 500 ns longer (median 32,417 ns against
  31,917 ns), as in run 1.
- Still not known: whether any of this shows on a Linux machine. The valid-against-rejected
  comparison of T22 (comparison (b)) is not part of these runs.

## What follows

As `DIAGNOSIS.md` says for "cause 1, timing mode removes it": the core switches the timing
mode on around its own secret-key work on Apple silicon, the recorded test measures with
the mode on, and the T22 series is run again by a rule committed before it. Both causes lead
to that same step. T22 on the M5 stays recorded as failed until that series passes. The
Linux series is still owed, and it matters more now: processors without such a mode get no
help from this step.
