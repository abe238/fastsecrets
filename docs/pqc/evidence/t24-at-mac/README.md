# T24 on the M5: the helper that stays running, with the screen locked

Date: 2026-12-08, 22:56 to 23:16 UTC. The owner was at the Mac (their answer "A: Today,
when I'm at the Mac", then "Let's do it now"). Evidence for `docs/pqc/plan-v4.md`: T24,
U18, U19. The binary and the helper are the release build of the integration branch at
`0a451df` (`tests/harness/speed-prefix.sh`, default features, the chip build of the
helper). Paths are shortened to `<scratch>` and `<worktree>`; the SSH caller's name is cut
to `sshd-session`.

**Not done: sleep and wake.** The owner locked the screen and replied "done", but no gap
shows in the reads, so the Mac never slept. Asked again, the owner had to leave. The sleep
case moves to the release candidate on the owner's machines (W9, section 7). A read after
a restart before login (it must fail) was not tried either.

## What ran

`session.sh` made one throwaway post-quantum chip key through the real helper
(`u19tool make`, source in `../u19-at-mac/u19tool-main.rs`: one "make a key" request, the
key file written with mode 600 in a temporary folder, one scope encrypted to it with a
made-up value). It then read that scope as pairs: once with the option of plan 5.9 off (a
fresh state folder per read) and once with it on (a state folder that holds the marker
`chip-helper.on`, kept for the session). Pairs came from a shell every 5 seconds, and from
a temporary launchd job and over SSH to this Mac every 30 seconds. `read2.sh` does one cold
`get` with an empty environment and `FASTSECRETS_TRACE=1`, and logs the exit code, whether
the value matched (never the value), the time, the lock state (`ioreg`,
`CGSSessionScreenIsLocked`), whether the read was served by the helper that stays running
(the trace line `served: read`) or went the per-read way (`chip helper start`), any change
of the state folder's last-fallback reason, and the helpers running for that folder.

`session.sh` had a fixed 14-minute window, which was about to close while the screen was
still locked. `session2.sh` continued with the **same key**: its key file, binary and
store were copied into a new temporary folder before `session.sh` removed its own, so no
second key was made. `session2.sh` started its own helper (a new state folder) while the
screen was locked. It stopped on a stop file after the owner left.

Both scripts ended their helper, removed the launchd job, the key file and the folder,
and logged it (last line of each log). Checked afterwards: no folder, no helper process,
no job.

Chip keys made on the owner's Mac: 1.

## Results

| | Reads | Right | Failed | With the screen locked |
|---|---|---|---|---|
| `session.sh` | 432 | 432 | 0 | 58 |
| `session2.sh` | 254 | 254 | 0 | 48 |

The screen was locked from 23:07:33 to 23:09:29 UTC (about 2 minutes). Reads with the
screen locked, all right:

| Caller | Option off | Option on |
|---|---|---|
| Shell | 40 | 39 |
| launchd job | 6 | 7 |
| SSH | 7 | 7 |

- Every read with the option on was served by the helper that stays running, except the
  first of each session, which started it and went the per-read way. No read with the
  option off was served. No fallback reason was recorded. One helper per state folder at
  every read.
- The helper of `session2.sh` started while the screen was locked (23:08:02) and served
  from then on.
- The helper of `session.sh` had been running since 22:56:07 and kept serving through the
  lock and after it.
- `__CF_USER_TEXT_ENCODING`: present in the shell, absent in the launchd job and the SSH
  session, as in U19.
- Times are recorded only: the 341 served reads took 21 to 36 ms (median 23) end to end
  in these scripts, which time a shell pipeline around the read and log it. They are not
  the T16 numbers.

So for the locked screen, the rule of 5.9 holds on the M5: with the option on, a read
gives the same result as with it off, from a shell, a background job and SSH, both with a
helper started before the lock and with one started during it.
