# T22 on Linux: the arms run, read by its rule

The rule is `LINUX-ARMS.md` (committed before the run, `85fd8c2`), which adds the time limit
and the load clauses to `LINUX.md` and reads the arms by points 1 to 5 of `DIAGNOSIS.md`.
This file only applies it. The recorded runs were read in
`LINUX-READINGS-2026-12-07.md` ("recorded runs passed, arms run owed").

**Result: the arms run is clean, and with the recorded runs T22 on Linux passes by
`LINUX.md`.** `RR`, `FR` and `FF` are all below 4.5, the 1-minute load average was at most
4 at the start and at the end, and the file has its `exit:` line. It is one arms run: it
says nothing about a cause, and `DIAGNOSIS.md` would ask for two to four to settle one.

## The run

On the owner's Linux server, a hosted virtual machine (AMD EPYC 9354P, 8 cores, Linux
6.8.0-155-generic), the same program as the recorded runs (SHA-256
`249a61be54088b2e7d4736a66a225c4a19a07221e425571081a1138db40ddc4b`, checked on the server
before the run), copied again into a new temporary folder. One core, nothing installed.
Runner `arms-linux-2026-12-08.sh`, its log `arms-linux-2026-12-08.log`, the result
`diagnose-linux-2026-12-08-arms-1.txt` (SHA-256
`391890dc670301b3baba00e5c48a9ec955f1f7577e203d1cb2e28dc7d83e71bd`).

| Item | Value |
|---|---|
| Started | 04:42:30 UTC, after 0 s of waiting for the load |
| Ended | 06:02:49 UTC, rc 0 |
| Wall time | 4,819 s of the 5,100 s allowed (the program's own count: 4,814.3 s) |
| Load, 1 minute, start to end | 1.14 (runner) and 1.21 (program header) to 1.85 |
| Steal ticks during the run | 97,755 (all cores, from `/proc/stat`) |
| `exit:` line | `exit: 0` |
| Timing mode | not available on this machine |
| Positive control | leak seen, max \|t\| 1196.781: the harness works |

After the run the files were copied back and compared by SHA-256 (identical), no process
of the run was left, and the temporary folder was removed.

## The arms (10,000,000 measurements per arm)

| Arm | What it compares | raw t | max \|t\| | Where | Reading |
|---|---|---|---|---|---|
| `RR` | random against random | 0.025 | 1.090 | crop 0 | below 4.5, and below 3.5 |
| `FR` | one fixed ciphertext against random | -0.442 | 3.005 | crop 1 | below 4.5, and below 3.5 |
| `FF` | one fixed ciphertext against another | 1.465 | 1.465 | raw | below 4.5, and below 3.5 |

## Points 1 to 5 of `DIAGNOSIS.md`

1. `RR` is below 4.5: the harness is sound at this count on this machine, and the rest of
   the file is read.
2. `FF` is below 4.5: no dependence on which ciphertext is decapsulated was seen.
3. `FR` is below 4.5: nothing was seen, so the clean `FF` says nothing about a cause. This
   `FR` is one draw for point 4.
4. The sign: no `FR` draw on Linux shows a difference, so there is no sign to read.
5. The split by predecessor. The eight values of `RR` are inside 4.5 (largest size 2.012),
   so the split is sound and is read. `FR`, class 0: -1.662, 0.209, 0.524, -0.750: none at
   or beyond 4.5. `FF`: class 0 1.021, -1.569, -0.439, 0.518; class 1 -0.527, 0.302,
   0.925, -1.168: no column with class 0 at or below -4.5 and class 1 at or above 4.5.
   Repetition was not seen directly.

The largest value in the file outside the control is `FR` at crop 1, -3.005 (class 0, the
fixed ciphertext, faster). It is below 3.5, so by `DIAGNOSIS.md`'s terms it is clean, not a
near miss. It is reported because it is the largest, not because the rule gives it a
meaning.

## What this does and does not say

From `LINUX.md`, written before the runs:

- A pass says: on this virtual machine, in these looks, the test found no dependence of the
  unwrap time on the ciphertext. Six recorded looks (one of them at 10,000,000) and one
  arms run at 10,000,000 per arm, and no more.
- A pass on a shared virtual machine is weaker than one on a machine of one's own: the
  noise of the host hides small differences.
- It says nothing about other processors (Intel, other AMD generations, arm64 servers) or
  about the release pipeline's own build of the same source.
- It is a statistical test on one machine. It is not a proof and not an audit.

## What follows

- **T22 on Linux passes**, by `LINUX.md`: the recorded runs passed
  (`LINUX-READINGS-2026-12-07.md`) and the arms run is clean.
- **T22 as a whole:** on the M5 it passes with the timing mode on
  (`RERUN-READINGS-m5-2026-12-07.md`); on this Linux machine it passes with no timing
  mode. No run of any kind exists on an Intel processor, on another AMD generation, or on
  an arm64 Linux machine.
- Nothing here is a statement about the `ml-kem` crate or about fastsecrets 0.6.0. No
  attack was tried and none is claimed.
