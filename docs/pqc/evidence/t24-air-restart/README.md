# T24 restart case: a chip read after a restart (2026-12-09)

Plan T24's last open case: a read after the Mac restarts. Run with the machine owner's
say-so on a MacBook Air (Apple silicon, macOS 27.2.1, FileVault on), with one throwaway
chip key made for the run and deleted after it. Nothing was installed.

## What ran

- `setup2.sh` copied the on-demand build of commit `cfd475f` (`--no-default-features`,
  the build 1.0.0 ships) and its chip helper into a folder in the home folder (it survives
  a restart; `/tmp` would not), made the chip key there, and read once with the helper off
  and twice with it on. The chip code has not changed since `cfd475f` (one comment in
  `chip-helper/main.swift`).
- `watch2.sh` then read over SSH every 10 seconds, a read with the helper off and one with
  it on, and logged each result (never a value) with the boot time and the console user.
- The owner restarted the Air and logged in at its screen.
- `cleanup2.sh` stopped the helper and removed the folder and the key.

`setup-2026-12-09.log` is the setup, `watch-2026-12-09.log` the watch. The first setup
reads failed because the folder's store had no format file; the file was added and the
reads after it are the ones that count.

## Result

| When | What the log shows |
|---|---|
| 14:37 to 15:00 (before the restart, 134 rounds) | Every read right. With the helper on, every read served by the helper that stays running. |
| 15:00 to 15:02 (restart, login) | No SSH connection for 2 min 45 s (11 tries time out). The Air booted at 15:00:19 (its boot time) and the console login is at 15:02 (`last`). The address the watcher used did not answer before login, so no read before login could be tried. |
| 15:02:58 (first round after login) | New boot time. The read with the helper off is right. The first read with it on is right, finds no helper, and starts one. |
| 15:03 to 15:14 (66 rounds) | Every read right; every read with the helper on served by the helper that read started. |

No helper or folder was left after cleanup.

Not tested: a read after a restart and before the first login (a job, or SSH over an address
that answers then). Such a read is expected to fail: the chip key is usable only after the
first unlock.
