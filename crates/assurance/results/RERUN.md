# T22 on the M5: the series with the timing mode on

Written on 2026-12-07, after the diagnosis (`DIAGNOSIS-READINGS-m5-2026-12-07.md`) and
before any run of this series. Committed before those runs, so the rule below cannot be
fitted to their results.

## Why another series

T22 failed on the M5 (`SUMMARY-m5-2026-12-07.md`). The diagnosis
(`DIAGNOSIS-READINGS-m5-2026-12-07.md`) found, in both of its runs, that comparison (a)
fails without Apple's data-independent-timing mode and is clean with it. It did not pin
down why: by the rule's letter the label is "the time depends on the ciphertext", and the
second run taken alone looks like the processor treating a repeated computation
differently. Both lead here. Since W2d (merged into the integration branch in `af64a7d`)
the core switches that mode on around every secret-key operation, and the recorded timing
test switches it on for its measuring thread. This series asks one question: does the
recorded test pass that way.

What the series measures and what it does not: the timing program times the ML-KEM-768
decapsulation call of the pinned `ml-kem` crate directly, with the mode set by the
program's own code (the same switch source as the core's, compiled in). It does not go
through the core. That the core has the mode on during the unwrap itself is shown by a
separate test in the core (`timing_mode_is_on_during_the_unwrap`), which records the mode
from inside the unwrap of a real post-quantum identity.

The earlier failure stays in the record. It describes the measured call without the mode.

## What changed since the failed series

- The measurement: the timing program switches the timing mode on for its measuring
  thread, reads it back before and after each batch and says so in its output. The
  measured call itself is the same as in the failed series.
- `record-timing.sh` takes a third argument, `--no-timing-mode`, for the comparison run
  of item 3, and every file's header now holds the SHA-256 of the timing program.
- Nothing else: the same comparisons, the same counts, the same crops, the same threshold
  (4.5), the same build profile. The program is built once, from the source at `df89e21`
  (this file and the record script changed after that commit; the program's source did
  not). Its SHA-256 is
  `f07af06eb0865f6a2a2c6a2de08c21f7a7b56670cd31f3c863d8d1bf70960bc8`, and it is checked
  before every run.

## The runs

All with `record-timing.sh`, one after the other.

1. Five runs at 1,000,000 measurements per comparison. Files
   `timing-m5-2026-12-07-mode-1.txt` to `-5`.
2. Two runs at 10,000,000 measurements per comparison. Files
   `timing-m5-2026-12-07-mode-10m-1.txt` and `-2`. Two, because the failed series showed
   its difference only at this count.
3. One run at 10,000,000 with `--no-timing-mode`, for comparison only. File
   `timing-m5-2026-12-07-nomode-10m.txt`. It is not part of the rule: whatever it shows,
   it neither passes nor fails this series. It is recorded so that the two states can be
   compared with one program.

The file names keep the date the series starts, even if a run ends after midnight UTC.

Each run draws a new key and a new fixed ciphertext and starts with the positive control.
A control that does not see its leak voids that file and stops the series.

The Mac runs nothing else of ours during a run: no build, no test, no search, no call to
another machine. Until a run ends, the only work beside it is reading and writing files.
A run does not start while the 1-minute load average is above 9. The runs are started
under `caffeinate -i`, so the Mac does not go to sleep in the middle of one.

## The rule

- **Pass:** each of the seven runs of items 1 and 2 is below 4.5 in both comparisons,
  began and ended with a 1-minute load average of at most 9, and reports the timing mode
  as on before and after every batch.
- **A run that is below 4.5 but over the load ceiling** does not count toward a pass. It
  is kept, named in the summary, and repeated when the Mac is calmer.
- **A run in which the mode read back as off at any check** is void: it measured
  something else. It is kept and named, the cause is found first, and the series starts
  again from its first run.
- **Any run of items 1 and 2 at or above 4.5 in either comparison, at any load:** T22 on
  the M5 fails with the mode on. The series stops there. That goes to the owner with the
  files, as "the timing mode does not make the recorded test pass on this machine",
  together with the options in `DIAGNOSIS.md` under "Cause 1, timing mode does not remove
  it". No further run of the same kind is made to outvote it.
- **A file with no `exit:` line** comes from a run that was interrupted (the command was
  stopped, or the Mac went down). It is void whatever it holds so far. It is kept, named
  in the summary, and the run is repeated.
- **A repeat** is made only for a run that was void for load or for an interruption,
  never for a run at or above 4.5. Its file carries the name of the run it repeats with
  `-repeat-1` (then `-repeat-2`) before `.txt`, and it takes that run's place in the rule.
- No run is dropped. Every file stays in this folder.

With seven runs, two comparisons each and 101 tests per comparison, a true "no
difference" trips this rule about once in a hundred series at most (1,414 tests, each
passing 4.5 by chance about 7 times in a million; an upper bound of the same kind as in
`PROTOCOL.md`, which treats the tests as independent, which they are not). That price is
accepted again.

## What a pass does and does not say

- It says: on this Apple silicon Mac, with the mode the product switches on, the recorded
  test finds no dependence of the unwrap time on the ciphertext at these counts.
- It does not say anything about processors that have no such mode a program can set
  (Intel and AMD). The README states that limit.
- It does not replace the Linux series, which is still owed.
- It is a statistical test on one machine. It is not a proof and not an audit.
