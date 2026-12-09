# T22 on Linux: the arms run, the rule for it

Written on 2026-12-08, after the owner allowed the run (85 minutes of one core, one try)
and before it starts. Committed before the run. Nothing below is changed after the first
arm has measured.

`LINUX.md` already holds the rule for reading the arms (`RR`, then `FR` and `FF`, by points
1 to 5 of `DIAGNOSIS.md`) and says what a clean arms run adds to the recorded runs
(`LINUX-READINGS-2026-12-07.md`: "recorded runs passed, arms run owed"). This file adds
only what `LINUX.md` could not know: the time limit, and what happens when the server is
busy.

## The run

One run of the diagnosis arms without a timing mode (`FR`, `FF`, `RR`), 10,000,000
measurements per arm, with `diagnose-timing.sh`, on the same server, with the same program
(SHA-256 `249a61be54088b2e7d4736a66a225c4a19a07221e425571081a1138db40ddc4b`, checked
before the run) copied again into a new temporary folder. The build facts in its header
are the ones of the recorded runs (harness commit `4cc4b79`), because the program is the
same file. File `diagnose-linux-2026-12-08-arms-1.txt`. About 83 minutes (4,990 s by the
smoke run's times; the recorded run at 10,000,000 took 3,868 s against an estimate of
3,930 s).

## The time

The owner gave 85 minutes of one core for one try: 5,100 s of wall time for the run,
counted as before. Time spent waiting for the load to fall does not count. The run is
started once and ended by force at 5,100 s. A file ended that way has no `exit:` line and
is void, kept and named. There is no second run without the owner's yes.

## The load

As in `LINUX.md`: the run does not start while the 1-minute load average is above 4 (the
runner waits up to 30 minutes, then stops without a run), and a run that began or ended
above 4 does not count. Two of the eight recorded runs ended that way with nothing of ours
running but the run, so this can happen here too.

- **Any arm at or above 4.5 is read at any load**, as a recorded run is: load on a shared
  machine lands on both classes alike and does not push |t| up. `RR` at or above 4.5: the
  harness is not sound at this count on this machine and nothing else in the file is read.
  With `RR` below 4.5, `FR` or `FF` at or above 4.5: a difference was seen, T22 on Linux
  is not passed, whatever the load was.
- **All three arms below 4.5 and the load at most 4 at start and end:** the arms run is
  clean, and with the recorded runs T22 on Linux passes by `LINUX.md`.
- **All three arms below 4.5 but the load above 4 at its start or its end:** the run does
  not count. It is kept and named, T22 on Linux stays "recorded runs passed, arms run
  owed", and a repeat waits for the owner's yes.
- A file with no `exit:` line is void whatever it holds, kept and named.

One arms run cannot settle a cause (`DIAGNOSIS.md` asks for two to four); it is reported as
one run.
