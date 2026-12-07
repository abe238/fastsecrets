# T22 on Linux: the series on the owner's server

Written on 2026-12-07, after the M5 series with the timing mode on
(`RERUN-READINGS-m5-2026-12-07.md`) and before any recorded run on Linux. Committed before
those runs, so the rule below cannot be fitted to their results.

## Why this series

`PROTOCOL.md` ends with "the same series on a Linux machine", and `DIAGNOSIS.md` says the
Linux series is owed "with the same arms minus the timing mode". On Apple silicon the
default key is a chip key and the software unwrap does not run for it, so Linux is where
software ML-KEM runs most. And a processor with no timing mode that a program can set
gets no help from what fixed the recorded test on the M5.

## The machine

The owner's Linux server, used with the owner's yes for at most two hours of one core. It
is a hosted virtual machine: 8 virtual cores of an AMD EPYC 9354P, x86_64, Linux 6.8.
Three things follow, and they are stated before the runs:

- It has no data-independent-timing mode a program can set. Every file must say "not
  available on this machine, measured without it".
- Other services of the owner run on it the whole time, and other customers' machines
  share the same host. The load average inside the machine does not see what the host's
  other machines do. The series log notes the "steal" time of each run (time the host
  gave to others) so that it can at least be seen. Noise of this kind lands on both
  classes alike: it makes the test less sensitive and does not push |t| up.
- One measurement takes about four times as long as on the M5 (see the smoke run), so the
  two hours hold fewer runs than `RERUN.md` had.

## The program

Built once, on the M5, for `x86_64-unknown-linux-musl` (the target the Linux release is
built for), with the same compiler version (rustc 1.97.1), the same profile and the same
locked dependencies as the M5 program, from the same source (the program's source has not
changed since `df89e21`). Its SHA-256 is
`249a61be54088b2e7d4736a66a225c4a19a07221e425571081a1138db40ddc4b`, checked on the server
before every run. It is not the release pipeline's build: that one is compiled on a Linux
machine and linked with that machine's musl tools, this one was linked with the compiler's
own linker (`rust-lld`). Only the program and the two record scripts are copied to the
server, into one temporary folder that is deleted afterwards. Nothing is installed there.

The record scripts cannot ask a compiler or a checkout on the server, so they take the
compiler version and the commit from the machine that built the program (`T22_RUSTC`,
`T22_COMMIT`) and write a `built:` line. The commit named in every file is the commit
that holds this rule.

## The smoke run, and one thing seen that should not have been

Before this file was written, three short runs were made on the server to learn how long
a run takes: the positive control (5.4 s, leak seen), the recorded test at 100,000
measurements (43.1 s) and the diagnosis arms at 100,000 per arm (54.7 s). 104 s of the two
hours in all. Short runs are not readings, and the plan was to look at the times only.

The filter that printed the times also printed the three verdict lines of the short arms
run, so those values were seen before this rule was committed: `FR` 1.764, `FF` 2.604,
`RR` 3.162, at 100,000 measurements per arm. The values of the short recorded run were
not printed and have not been looked at. The contents of this rule (which runs, the
threshold, the arms clause, the load ceiling, what a pass says) were fixed before the
smoke run, from `PROTOCOL.md`, `DIAGNOSIS.md` and `RERUN.md`; what the smoke run decided
is only how many runs fit into two hours.

From those times: a run at 1,000,000 takes about 400 s, a run at 10,000,000 about 3,930 s,
an arms run at 10,000,000 per arm about 4,990 s.

## The runs

In this order, one after the other, started by one script on the server.

1. Five runs at 1,000,000 measurements per comparison, with `record-timing.sh`. Files
   `timing-linux-2026-12-07-1.txt` to `-5`.
2. One run at 10,000,000 measurements per comparison. File
   `timing-linux-2026-12-07-10m.txt`. One and not two: a second one does not fit.
3. One run of the diagnosis arms without a timing mode (`FR`, `FF`, `RR`), 10,000,000
   measurements per arm, with `diagnose-timing.sh`. File
   `diagnose-linux-2026-12-07-arms-1.txt`. **Items 1 and 2 take about 100 minutes with the
   smoke run, so this run does not fit into the two hours after them.** It is made only
   if the owner gives more time, or if the recorded runs stop early and what is left of
   the two hours covers it (see the rule).

Items 1 and 2 are the series of `PROTOCOL.md`: the same counts, the same threshold, the
same program source. The file names keep the date the series starts.

Each run draws a new key and new ciphertexts and starts with the positive control. A
control that does not see its leak voids that file and stops the series.

A run does not start while the 1-minute load average is above 4 (half of the machine's 8
cores); the script waits for up to 30 minutes and then stops. The process is not pinned to
a core, as on the M5. During a run, the only other work of ours on the server is one
short login every five minutes that reads the last lines of the series log.

**The two hours.** Before each run the script adds up the time used so far (the smoke run
included) and does not start a run whose estimate, plus 15 percent, is more than what is
left. A run that is started is ended by force when the two hours are over. The record
scripts' own deadlines (4 and 6 hours) are never reached.

## The rule

- **The recorded runs pass** when each of the six runs of items 1 and 2 is below 4.5 in
  both comparisons, began and ended with a 1-minute load average of at most 4, and says
  that the timing mode is not available on this machine.
- **T22 on Linux passes** only when the recorded runs pass and the arms run of item 3
  exists and is clean: `RR`, `FR` and `FF` all below 4.5. Until the arms run exists, the
  result is "recorded runs passed, arms run owed", not a pass.
- **Any recorded run at or above 4.5 in either comparison, at any load:** T22 on Linux
  fails. No further recorded run is made, so nothing can outvote it. The arms run is then
  the diagnosis: it is made if what is left of the two hours covers it, else it waits for
  the owner's yes. The failure goes to the owner with the files. On this machine there is
  no timing mode to switch on, so the options are those of `DIAGNOSIS.md` without that
  one: wait for a fix upstream, another implementation, ship with the exposure stated, or,
  if the arms point to repetition and not to the bytes, the owner's decision about what
  the gate measures.
- **The arms run**, read by points 1 to 5 of `DIAGNOSIS.md`: `RR` at or above 4.5 means the
  harness is not sound at this count on this machine, and nothing else in that file is
  read. With `RR` clean, `FR` or `FF` at or above 4.5 means a difference was seen on this
  machine: T22 on Linux is then not passed, whatever the recorded runs say. One arms run
  cannot settle a cause (`DIAGNOSIS.md` asks for two to four); it is reported as one run.
- **A run that is below 4.5 but over the load ceiling** at its start or its end does not
  count. It is kept, named in the summary, and repeated if the two hours allow it.
- **A file with no `exit:` line** comes from a run that was interrupted or ended by force.
  It is void whatever it holds, it is kept and named, and the run is repeated if the two
  hours allow it.
- **A repeat** is made only for a run that was void for load or for an interruption, never
  for a run at or above 4.5. Its file carries the name of the run it repeats with
  `-repeat-1` before `.txt`.
- **If the two hours end first**, the series is reported as not finished, with what
  exists. More time needs the owner's yes.
- No run is dropped. Every file comes back from the server and stays in this folder,
  together with the series log.

With six recorded runs of two comparisons and one arms run of three arms, 101 tests each,
a true "no difference" trips this rule about once in a hundred series at most (1,515
tests, each passing 4.5 by chance about 7 times in a million; an upper bound that treats
the tests as independent, which they are not). That price is accepted again.

## What a result does and does not say

Written before the runs.

- A pass says: on this virtual machine, in these looks, the recorded test found no
  dependence of the unwrap time on the ciphertext. It is "not seen in six looks, one of
  them at 10,000,000", and no more. The M5 series showed why that wording matters: its
  comparison run at 10,000,000 without the mode was clean on a chip where three other
  measurements of the same comparison showed a difference.
- A pass on a shared virtual machine is weaker than one on a machine of one's own: the
  noise of the host hides small differences.
- It says nothing about other processors (Intel, other AMD generations, arm64 servers) or
  about the release pipeline's own build of the same source.
- A failure says that the recorded test sees a difference on a processor where no timing
  mode can be switched on. It does not say a key can be recovered. No attack is tried.
- It is a statistical test on one machine. It is not a proof and not an audit.
