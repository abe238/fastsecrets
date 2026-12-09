# T22 on Linux: the series on the owner's server, read by the rule in `LINUX.md`

The rule was committed (`4cc4b79`) before the first recorded run started; every result
file names that commit. This file only applies the rule. Its two possible result
paragraphs were written while run 1 was measuring, before any result was seen, and a third
(for a series that cannot be finished) while the 10,000,000 run was measuring, before any
t value of any file was read. The one that applies is kept below; where I departed from
the third, the section on the second repeat says so.

**Result: the recorded runs passed; the arms run is still owed, so T22 on Linux is not
yet called passed.** Each of the six recorded runs that count is below 4.5 in both
comparisons, began and ended with a 1-minute load average of at most 4, and says that the
timing mode is not available on this machine. The rule asks for one more thing before "T22
on Linux passes": the diagnosis arms without a mode, which did not fit into the two hours.

**What that is worth, stated first so it is not missed.** As `LINUX.md` said before the
runs: "not seen in six looks, one of them at 10,000,000", on a shared virtual machine
whose noise hides small differences. The five runs at 1,000,000 could not tell the two
states apart on the M5 either; the weight is on the one run at 10,000,000, and on the M5
one such look without the mode came out clean where three others did not. This machine
has no timing mode a program can set, so nothing here says why the test is clean, only
that it is.

Two runs do not count, both for load and both below 4.5: run 4 and its first repeat. They
are in the table and in the folder.

## The runs

All on the owner's Linux server (a hosted virtual machine: 8 virtual cores of an AMD EPYC
9354P, x86_64, Linux 6.8.0-155), harness commit `4cc4b79`, one after the other, started by
one script on the server (`series-linux-2026-12-07.sh`; the two repeats by
`repeat-linux-2026-12-07.sh`). Every file's header holds the SHA-256 of the timing
program, `249a61be54088b2e7d4736a66a225c4a19a07221e425571081a1138db40ddc4b`, the value
written into `LINUX.md` before the series; the runner also checked it before every run.
The record scripts on the server were the ones of that commit (their hashes were compared
after the copy back). All file names start with `timing-linux-2026-12-07-`.

| File | Start (UTC) | Count | (a) max \|t\| | (a) raw t | (b) max \|t\| | (b) raw t | Load, start to end | Time | Steal | Reading |
|---|---|---|---|---|---|---|---|---|---|---|
| `1.txt` | 15:38 | 1,000,000 | 1.481 (crop 0) | -0.748 | 2.964 (crop 10) | -0.401 | 0.70 to 1.60 | 386.4 s | 5.7% | below, counts |
| `2.txt` | 15:45 | 1,000,000 | 2.893 (crop 3) | -0.910 | 1.046 (crop 0) | 0.023 | 1.60 to 2.52 | 384.2 s | 5.3% | below, counts |
| `3.txt` | 15:51 | 1,000,000 | 2.337 (crop 96) | -0.712 | 2.205 (crop 12) | 0.119 | 2.52 to 1.83 | 383.3 s | 4.9% | below, counts |
| `4.txt` | 15:58 | 1,000,000 | 1.753 (crop 63) | -0.715 | 1.657 (crop 6) | 0.571 | 1.83 to 4.44 | 412.2 s | 13.5% | below, **does not count** (load at the end) |
| `5.txt` | 16:05 | 1,000,000 | 1.649 (crop 8) | -1.342 | 3.071 (crop 4) | 0.347 | 3.22 to 3.91 | 404.1 s | 11.0% | below, counts |
| `10m.txt` | 16:12 | 10,000,000 | 1.512 (crop 2) | -0.313 | 2.174 (crop 18) | -0.590 | 3.91 to 2.32 | 3862.1 s | 7.9% | below, counts |
| `4-repeat-1.txt` | 17:21 | 1,000,000 | 1.735 (crop 14) | 0.046 | 1.416 (crop 78) | -1.091 | 1.26 to 4.15 | 383.1 s | 4.9% | below, **does not count** (load at the end) |
| `4-repeat-2.txt` | 17:31 | 1,000,000 | 2.301 (crop 99) | 2.164 | 2.395 (crop 57) | -0.194 | 1.70 to 3.85 | 397.5 s | 12.9% | below, counts (in place of run 4) |

A script took every value from its file and checked each file against the rule; the
table above was then written from the script's output and compared with it. "Time" is the
file's own `elapsed` line for the recorded part. "Steal" is the time the host gave to
other machines during the run, as a share of all eight cores' time: the runner read the
`steal` column of `/proc/stat` before and after each run (the counts are in the series
log; 100 ticks per second assumed). The highest value among the runs that count is 3.071
(run 5, comparison (b), crop 4). The highest of all eight files is the same one.

Every file: control exit 0 (the positive control saw its leak), exactly one timing mode
line in the recorded part, which reads "not available on this machine, measured without
it", and an `exit: 0` line.

## The clauses of the rule, one by one

- **The recorded runs pass** when each of the six runs is below 4.5 in both comparisons,
  began and ended with a load of at most 4, and says the mode is not available. Runs 1, 2,
  3, 5 and the 10,000,000 run meet all three. Run 4 is below 4.5 and ended at a load of
  4.44, so it does not count; its place is taken by its second repeat, which meets all
  three. Six runs count. **Met.**
- **T22 on Linux passes** only with a clean arms run too. **Not met: no arms run exists.**
  The result is "recorded runs passed, arms run owed", as the rule words it.
- **Any recorded run at or above 4.5, at any load:** none. All eight files are below 4.5
  in both comparisons, the two that do not count included.
- **The arms run:** not made. After the 10,000,000 run 1,229 s of the two hours were left
  and the arms run needs about 4,990 s, so the runner did not start it (series log:
  "arms run not made: it waits for more time").
- **A run below 4.5 but over the load ceiling does not count, is kept, named, and repeated
  if the two hours allow it.** Run 4 (4.44 at its end) and its first repeat (4.15 at its
  end). Both are kept and named here.
- **A file with no `exit:` line:** none.
- **A repeat only for a run that was void for load or an interruption, named `-repeat-1`.**
  See the next section: there are two repeats, and the rule names only one.
- **If the two hours end first:** they did not. 6,761 of 7,200 s were used.
- **No run is dropped.** All eight result files and the series log
  (`series-linux-2026-12-07.log`) are in this folder, with the three files of the smoke
  run (`smoke-linux-2026-12-07-*.txt`). Those are short runs at 100,000 measurements, far
  below the 1,000,000 a reading needs, and no clause of the rule reads them. Their values,
  so that nothing in this folder is unread (the short recorded run's were first looked at
  after this series was read): control 1194.561 (leak seen); (a) 2.485, (b) 1.506; arms
  `FR` 1.764, `FF` 2.604, `RR` 3.162.

## The second repeat, and which load reading governs

Both points were written down before any t value was read (the notes carry their times:
17:03 and 17:31 UTC; the first t value was read after 17:42 UTC, when all files were
back).

- **Which load reading governs.** Each file carries its own load lines and the series log
  carries the runner's readings a moment before and after. A run counts only when every
  one of the four readings is at most 4. In this series the file's readings and the log's
  are the same numbers for every run, so the question did not arise.
- **The second repeat.** The first repeat of run 4 ended with a load of 4.15, so it does
  not count either. 841 s of the two hours were left and a run at 1,000,000 takes about
  400 s, so the run was repeated once more, as `4-repeat-2.txt`. `LINUX.md` names only
  `-repeat-1`; it says a run that does not count for load is "repeated if the two hours
  allow it", and the first repeat was such a run. The choice used the load and the time
  left, nothing else. It could not turn a failure into a pass: a run at or above 4.5 fails
  at any load, and all three files of run 4 are here.
- **This departs from a note of my own, and the reader should know it.** At 16:42 UTC,
  while the 10,000,000 run was measuring, I had written a third result paragraph for the
  case that a run "did not count for load ... and its repeat did not fit into the two
  hours or did not count either": the series would then be reported as not finished. At
  17:31 the repeat did not count, and I repeated once more because the time allowed it. I
  hold that `LINUX.md` is the rule and that it says to repeat while the two hours allow;
  my 16:42 note was narrower than the rule. A reader who holds me to the note, or who does
  not accept a second repeat, reads the series as "five of six recorded runs count, one
  missing": not finished, neither pass nor fail.

A run on this machine ended over the ceiling twice out of eight times with nothing of
ours running but the run itself. The ceiling of 4 was chosen as half of the 8 cores
before the series; the machine's own services pass it now and then.

## The two hours

| Part | Seconds |
|---|---|
| Smoke run (before the rule) | 104 |
| Runs 1 to 5 | 392, 390, 389, 418, 410 |
| The 10,000,000 run | 3,868 |
| First repeat of run 4 | 388 |
| Second repeat of run 4 | 402 |
| **Used** | **6,761 of 7,200** |

These are the runner's wall times for each run, positive control included, so they are a
little above the files' `elapsed` lines. Waiting for the load to fall (30 s before run 5)
and the pauses between the series and the repeats are not counted: nothing of ours ran
then. 439 s were left unused.

## The server, before and after

- Copied to the server: the timing program, the two record scripts, the runner and the
  repeat script, into one temporary folder. Nothing was installed.
- During the runs, the only other work of ours there was one short login every five
  minutes that read the series log.
- After the last run every file was copied back and its SHA-256 compared with the
  server's (19 files, all identical). Then the sums were taken once more on the server,
  no run process was left, the temporary folder was removed, and a last look showed no
  such folder and no timing process.
- The copied files were searched for the server's name and login before they were put in
  this folder: none found. The `machine:` line holds the processor model only.
- If the owner gives time for the arms run, it is a new copy of the same program (checked
  by its hash) into a new temporary folder, under a new time limit stated then.

## What the result does and does not say

Copied from `LINUX.md`, written before the runs (its bullet about a failure is left out:
there was none).

- A pass says: on this virtual machine, in these looks, the recorded test found no
  dependence of the unwrap time on the ciphertext. It is "not seen in six looks, one of
  them at 10,000,000", and no more. The M5 series showed why that wording matters: its
  comparison run at 10,000,000 without the mode was clean on a chip where three other
  measurements of the same comparison showed a difference.
- A pass on a shared virtual machine is weaker than one on a machine of one's own: the
  noise of the host hides small differences.
- It says nothing about other processors (Intel, other AMD generations, arm64 servers) or
  about the release pipeline's own build of the same source.
- It is a statistical test on one machine. It is not a proof and not an audit.

And here only the recorded runs passed. On the M5, without the mode, the recorded test
came out clean once at 10,000,000 while the diagnosis arm for the same comparison was at
or above 4.5 in both diagnosis runs. So a clean recorded series without the arms is the
weaker half of the answer.

## What follows

- **T22 on Linux stays open** until the arms run exists: about 85 minutes of one core on
  the same server (three arms at 10,000,000 each), which needs the owner's yes. Without
  it the release step lists T22 on Linux as "recorded runs passed, arms run owed".
- **T22 as a whole:** on the M5 it passes with the timing mode on
  (`RERUN-READINGS-m5-2026-12-07.md`). On this Linux machine the recorded runs passed with
  no mode. No run of any kind exists on an Intel processor, on another AMD generation, or
  on an arm64 Linux machine with the mode.
- Nothing here is a statement about the `ml-kem` crate or about fastsecrets 0.6.0. No
  attack was tried and none is claimed.
- These files are committed on the assurance branch on the owner's Mac and are not
  pushed. Whether they are published, and whether anything goes to the maintainers of the
  `ml-kem` crate, is the owner's decision.
