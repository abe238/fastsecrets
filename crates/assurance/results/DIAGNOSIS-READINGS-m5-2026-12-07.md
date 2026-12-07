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

## Run 2

Not run yet.
