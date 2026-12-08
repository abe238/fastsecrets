# U19 and question 9: chip reads with the screen locked, and the prompt test, on the M5

Date: 2026-12-08, about 07:10 to 07:45 UTC, with the owner at the Mac. Evidence for
`docs/pqc/plan-v4.md`: U19, T19, T24, and the owner's questions 9 and 10 (twelfth update).
The binary and the helper were built from the integration branch at `109ab36`. Paths in
the logs are shortened to `<scratch>` and `<worktree>`; the SSH caller's name is cut to
`sshd-session`.

## The prompt test (question 9: "9 ok")

`prompt-test-2026-12-08.log`: the test `a_key_that_needs_a_prompt_fails_at_once`
(`tests/chip_real.rs`) ran once on the owner's Mac. It made one chip key that needs the
user for every use (flag `userPresence`), in memory only. The control, which loads that
key with interaction allowed and so may put a prompt on the screen, was still blocked
when it was killed after 3 seconds. The product's read of the same key failed at once
with no prompt. Passed.

## The locked screen (U19)

`session.sh` made one throwaway chip key through the real helper (`u19tool-main.rs`: one
"make a key" request, the key file written with mode 600 in a temporary folder, one scope
encrypted to it with a made-up value), started a temporary launchd job, then read once from
the job, once over SSH to this Mac and once from a shell, and then every 5 seconds from a
shell (and from the job every 30 seconds) for 12 minutes. `read.sh` does one cold `get`
with an empty environment and logs the exit code, whether the value matched (never the
value), the time, the lock state (`ioreg`, `CGSSessionScreenIsLocked`), whether the caller
carried `__CF_USER_TEXT_ENCODING` (its name only) and the first part of any error. At the
end the script removed the job, the key file and the folder, and logged it
(`session-2026-12-08.log`, last line).

| When (UTC) | Screen | Reads |
|---|---|---|
| 07:13:15 | unlocked | launchd 161 ms, SSH 40 ms, shell 45 ms: all right |
| 07:13:40 to 07:13:46 (locked between 07:13:35 and 07:13:40) | locked | right (shell 45 and 56 ms, launchd 49 ms) |
| 07:13:51 to 07:14:42 | locked | every read failed: exit 1 in 20 to 40 ms, no prompt, no hang, launchd included |
| from 07:14:47 | unlocked | right again, about 29 ms each, to the end |

- The failure started 11 to 16 seconds after the lock. The error came from the
  binary's P-256 step, one of the three codes the binary reads as "needs a prompt"
  (`src/se_macos.rs`; which one was not logged). Its message therefore named the wrong
  cause.
- Cause: the key's protection class, `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`
  (`chip-helper/main.swift`), taken from age-plugin-se 0.3.0. The plugin uses the same class
  for every key in 0.2.1 and 0.3.0 (read in its source, `Sources/Plugin.swift`), so a
  0.6.0 chip key should behave the same. Not run on a 0.6.0 key.
- The hourly sync runs `load`, which decrypts every scope, so with such a key it fails
  every hour the Mac stays locked (read in the code, not run).
- `__CF_USER_TEXT_ENCODING`: present in the shell, absent in the launchd job and the SSH
  session.
- Not run: SSH while locked (same cause, so expected to fail the same way), the ML-KEM step
  while locked (the P-256 step failed first), and sleep (no gap in the log).

## Option B, "after first unlock"

The owner chose B on 2026-12-08, provided a locked test passed (plan 3.5).

First, with the screen unlocked: `b-probe.swift` made one P-256 key and one ML-KEM-768 key
in the chip with `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` and
`.privateKeyUsage` only, in memory, reloaded each from its blob and ran one exchange each:
both secrets matched (`b-probe-2026-12-08.log`).

Then the locked test, with the owner at the Mac (`session-b.sh`, log
`session-b-2026-12-08.log`). It is `session.sh` with three differences: the key is made
by a scratch build of the helper whose only change is that class
(`helper-b-scratch.diff`), the read helper in the temporary prefix is that build too, and
every sixth loop read is joined by a read over SSH as well as one from the launchd job.

| When (UTC) | Screen | Reads |
|---|---|---|
| 07:39:06 | unlocked | launchd 254 ms, SSH 82 ms, shell 93 ms: all right |
| 07:39:33 to 07:41:41 (locked between 07:39:28 and 07:39:33, unlocked between 07:41:41 and 07:41:46) | locked | 35 reads, all right: 25 from a shell, 5 from the launchd job, 5 over SSH; 29 to 145 ms, one of 611 ms |
| 07:41:46 to 07:41:56 | unlocked | right |

The lock lasted about 2 minutes 10 seconds, well past the 11 to 16 seconds after which
every read failed with the old class. The script stopped on a stop file at 07:42:01 and
removed the job, the key file and the folder (last line of the log). Not run with a B key:
sleep, and a read after a restart before login (it must fail, by the class's definition).

CI on the branch with the change (`claude/pqc-u19-b`, `5f08ed1`, run 48011364806): 16 of
16 jobs green. On GitHub's Apple silicon machine the stock round trip passed with a key
made by the changed helper: stock age 1.4.0 and age-plugin-se 0.3.0 in both directions.
Five throwaway chip keys were made there in that run.

## Chip keys made on the owner's Mac

Four, each a P-256 and an ML-KEM-768 pair: the prompt test (memory only), the lock
session (its key file removed at 07:25:17), the B check (memory only), and the B lock
session (its key file removed at 07:42:01).
