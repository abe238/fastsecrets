# T22 on the M5: the series with the timing mode on, read by the rule in `RERUN.md`

The rule was committed (`6c96f19`, with two clauses added in `e8c7436`) before the first
run of this series started; every result file names `e8c7436` as its harness commit. This
file only applies the rule. The earlier failure (`SUMMARY-m5-2026-12-07.md`) stays in the
record: it describes the measured call without the timing mode.

**Result: the series passes.** Each of the seven runs of items 1 and 2 is below 4.5 in
both comparisons, began and ended with a 1-minute load average of at most 9, and has the
timing mode on at every check. By the rule, T22 on the M5 passes with the timing mode on.

**What the series does not show, stated first so it is not missed:** the comparison run
without the mode (item 3) was below 4.5 as well. So this series, taken alone, does not
show that the mode is what makes the test pass. The evidence that the mode removes the
difference is still the two diagnosis runs, which measured both states side by side. See
"The comparison run without the mode" below.

T22 as a whole is not done: the Linux series is still owed.

## The runs

All on the same Apple M5 Pro, macOS 27.2.1, harness commit `e8c7436`, one after the
other, each started under `caffeinate -i`. Every file's header holds the SHA-256 of the
timing program, `f07af06eb0865f6a2a2c6a2de08c21f7a7b56670cd31f3c863d8d1bf70960bc8`, the
value written into `RERUN.md` before the series; it was also checked before every run.
All file names start with `timing-m5-2026-12-07-`.

| File | Start (UTC) | Count | (a) max \|t\| | (a) raw t | (b) max \|t\| | (b) raw t | Load, start to end | Time | Reading |
|---|---|---|---|---|---|---|---|---|---|
| `mode-1.txt` | 14:17 | 1,000,000 | 1.729 (raw) | -1.729 | 2.182 (crop 17) | -0.899 | 2.02 to 3.28 | 102.3 s | below, counts |
| `mode-2.txt` | 14:19 | 1,000,000 | 1.858 (crop 0) | 0.151 | 2.385 (crop 83) | 1.092 | 3.28 to 4.41 | 105.9 s | below, counts |
| `mode-3.txt` | 14:20 | 1,000,000 | 1.676 (crop 61) | 1.516 | 1.430 (crop 77) | 1.102 | 4.41 to 2.93 | 110.5 s | below, counts |
| `mode-4.txt` | 14:22 | 1,000,000 | 2.466 (crop 72) | -1.031 | 2.131 (crop 49) | -0.710 | 2.93 to 3.00 | 101.9 s | below, counts |
| `mode-5.txt` | 14:24 | 1,000,000 | 2.234 (crop 17) | -0.486 | 2.770 (crop 78) | -0.829 | 3.00 to 3.92 | 102.0 s | below, counts |
| `mode-10m-1.txt` | 14:26 | 10,000,000 | 2.277 (crop 33) | 0.977 | 1.362 (crop 23) | 0.264 | 3.48 to 2.93 | 1005.2 s | below, counts |
| `mode-10m-2.txt` | 14:43 | 10,000,000 | 1.544 (crop 41) | 0.474 | 1.711 (crop 63) | -1.257 | 2.87 to 4.43 | 1169.7 s | below, counts |
| `nomode-10m.txt` | 15:03 | 10,000,000 | 2.101 (crop 0) | -0.101 | 2.523 (crop 15) | -1.526 | 4.40 to 5.30 | 1393.2 s | mode off, comparison only, not part of the rule |

Every positive control saw its leak (`control exit: 0` in all eight files), so no file is
void. Every file has its `exit:` line, so no run was interrupted. No run was over the load
ceiling, so no run was repeated. No run was dropped.

## The clauses of the rule, one by one

- **Below 4.5 in both comparisons:** the largest value in the seven runs is 2.466 in
  comparison (a) (`mode-4.txt`) and 2.770 in comparison (b) (`mode-5.txt`).
- **Load:** the highest 1-minute load at the start or the end of one of the seven runs is
  4.43.
- **Timing mode on at every check:** the recorded run in each of the seven files has
  exactly one timing mode line, "on for the measuring thread, read back before and after
  every batch", and `exit: 0`. That pair is the evidence, because of how the program is
  written (`src/bin/timing.rs`, `collect` and `mode_fail`): the bit is read back before
  each batch, at the end of each batch and once the guard is gone, and a reading that is
  not as required prints a second timing mode line ("reads back off ..., must be on; run
  stopped") and ends the run with exit code 4. No file has such a line.
- **Interrupted runs, repeats:** none.

## What ran on the Mac alongside the runs

Nothing else of ours while a run was measuring: file reads, file writes and status
messages only, as the rule asks. Between the four parts of the series (nothing measuring)
short shell calls read the results and started the next part. Other programs of the owner
were running on the Mac the whole time, as in the earlier series.

## How much the seven runs carry

- The five runs at 1,000,000 do not tell the mode on from the mode off. In the failed
  series, five of the six runs at 1,000,000 without the mode were below 4.5 too (1.325 to
  2.826 in comparison (a) in the five confirmation runs; the first run was 4.618), and
  the run at 10,000,000 showed the difference (6.359). The five short runs here are part
  of the rule and they pass, and that is all they say.
- The weight is on the two runs at 10,000,000, and after the comparison run it is less
  than was hoped for: see the next section.
- The figure "about once in a hundred series" in `RERUN.md` bounds how often a true "no
  difference" would fail this rule by chance. It is not a measure of how sure the pass is.

## The comparison run without the mode (item 3, not part of the rule)

The two paragraphs for this section were drafted before the run's numbers were seen, one
for each outcome, so the wording could not be fitted to the result. This is the one for a
run below the threshold, with the numbers filled in.

`timing-m5-2026-12-07-nomode-10m.txt`: the same program, the same count, the mode off
(`option: --no-timing-mode` in the header, and the recorded run's own line says "off
(--no-timing-mode), read back before and after every batch"; the program reads the bit
back as off before and at the end of every batch and stops if it is not). Comparison (a):
max |t| = 2.101 (crop 0), below the threshold. Comparison (b): 2.523 (crop 15), below the
threshold. Load 4.40 at the start and 5.30 at the end.

So this run does not show the difference that the earlier runs without the mode showed.
Comparison (a) at 10,000,000 without the mode has now been measured four times on this
Mac: three times at or above 4.5 (6.359 in the failed series; 5.567 and 15.035 in the two
diagnosis runs, arm `FR`, measured by the diagnosis collector) and once below (2.101,
here). With the recorded test's own collector that is one run at or above (the earlier
build) and one below (this build). The difference without the mode does not show in every
run. Two consequences:

- The two clean runs with the mode on, taken alone, are weaker evidence than they would be
  if every run without the mode failed: a run without the mode can be clean too. With the
  mode on, comparison (a) at this count has been below 4.5 four times out of four (1.340
  and 2.533 in the diagnosis runs, arm `FR+dit`; 2.277 and 1.544 here). Four clean runs
  with the mode against three failures and one clean run without it point the same way,
  and they are few.
- What does show that the mode removes the difference is the diagnosis
  (`DIAGNOSIS-READINGS-m5-2026-12-07.md`): in both of its runs the two states were
  measured side by side in one process, batch by batch in the same stretches of machine
  time, and the arm without the mode showed the difference (5.567, 15.035) while the arm
  with it was clean (1.340, 2.533). This series measured the two states one after the
  other, with a new key and a new fixed ciphertext for each run, so its comparison run
  neither contradicts that nor adds to it.

Why this run is clean is not known. Three things differ from the runs that showed the
difference, and none of them was tested:

- The draw. Every run has its own key and its own fixed ciphertext.
- The program. It was built from a later source commit than the two programs that showed
  the difference. The measured call and the pinned `ml-kem` crate are the same; the machine
  code around the call may be laid out differently.
- The state of the Mac. This run took 1393.2 s, against 1005.2 s and 1169.7 s for the two
  runs before it, and its load (4.40 to 5.30) was the highest of the eight. A busier Mac
  makes the test less sensitive.

By `RERUN.md` this run neither passes nor fails the series, and it is not repeated: a
repeat is made only for an interrupted run or one over the load ceiling, never because of
a number.

## What a pass does and does not say

Copied from `RERUN.md`, where it was written before the runs:

- It says: on this Apple silicon Mac, with the mode the product switches on, the recorded
  test finds no dependence of the unwrap time on the ciphertext at these counts.
- It does not say anything about processors that have no such mode a program can set
  (Intel and AMD). The README states that limit.
- It does not replace the Linux series, which is still owed.
- It is a statistical test on one machine. It is not a proof and not an audit.

And from what the series measures (`RERUN.md`, "Why another series"): the timing program
times the decapsulation call of the pinned `ml-kem` crate directly, with the mode set by
the same switch source as the core's. It does not go through the core. That the core has
the mode on during its own unwrap is shown by a separate test in the core
(`timing_mode_is_on_during_the_unwrap`).

Why comparison (a) fails without the mode in most runs was not pinned down (see
`DIAGNOSIS-READINGS-m5-2026-12-07.md`), and this series does not add to that. Nothing flat
should be said from these files about the `ml-kem` crate or about 0.6.0 beyond this:
at 10,000,000 measurements without the timing mode, comparison (a) was at or above 4.5 on
this chip in three of four measurements. Two of the four are runs of the recorded test,
one at or above (the earlier build) and one below (this series' build); the other two are
the same comparison in the two diagnosis runs, both at or above. No attack was tried and
none is claimed.

## What follows

- T22 on the M5: passed with the timing mode on, by this rule. The earlier failure without
  the mode stays recorded next to it.
- T22 on Linux: still owed. It matters more than before: a Linux machine without such a
  mode gets no help from the switch, and the GitHub arm64 Linux machine the tests ran on
  did not offer the mode.
- Open, and not needed for the rule: a run of the diagnosis arms (`timing --diag arms`)
  with this series' program would show whether this build still has the difference
  without the mode, side by side with the mode on. It would need its own rule, committed
  before the run.
- The release stays blocked on T22 until the Linux series exists and has been read.
