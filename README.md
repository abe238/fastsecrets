<h1 align="center">fastsecrets</h1>

<p align="center">
  <strong>Post-quantum secrets for AI agents, in 13 ms.</strong>
</p>

<p align="center">
  <a href="https://github.com/abe238/fastsecrets/releases/latest"><img src="https://img.shields.io/github/v/release/abe238/fastsecrets?color=4f3ee0" alt="GitHub release"></a>
  <a href="https://crates.io/crates/fastsecrets"><img src="https://img.shields.io/crates/v/fastsecrets?color=4f3ee0" alt="crates.io version"></a>
  <a href="https://github.com/abe238/fastsecrets/actions/workflows/ci.yml"><img src="https://github.com/abe238/fastsecrets/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE-APACHE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://github.com/abe238/homebrew-tap"><img src="https://img.shields.io/badge/homebrew-abe238%2Ftap-e0a030?logo=homebrew&logoColor=white" alt="Homebrew tap: abe238/tap"></a>
</p>

<p align="center">
  <a href="https://fastsecrets.abediaz.ai"><strong>Website</strong></a> ·
  <a href="https://fastsecrets.abediaz.ai/docs/">Docs</a> ·
  <a href="https://fastsecrets.abediaz.ai/story/">Story</a>
</p>

> **Coming from 0.x?** 1.0.0 is a fresh start: it does not read a 0.x store, and no further 0.x releases are planned.
> Move your secrets with the [upgrade page](https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md).

<p align="center">
  <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/demo-quickstart.webp" width="880" alt="Terminal demo: fastsecrets init --file creates a key and a store; echo sk-demo-not-a-real-key piped into fastsecrets set DEMO_TOKEN; fastsecrets list shows DEMO_TOKEN in scope all; fastsecrets run --mask DEMO_TOKEN starts a shell that prints DEMO_TOKEN is set, without the value ever being printed.">
</p>

One store, many machines. Each secret lives in a file encrypted with
[age](https://github.com/FiloSottile/age) in a git repository you own. Every file uses one of
age's post-quantum hybrids: ML-KEM-768 with X25519 for key files, ML-KEM-768 with P-256 for
Mac chip keys. fastsecrets reads and writes nothing else.

On 1.1.0 a chip-key read takes 13.30 ms, 3.84 ms more than 0.6.0's classic chip key (helper
on, back to back, one M5 Pro). A key-file read, timed the same way, takes 1.97 ms, against
3.04 ms on 0.6.0. Details in [Speed](#speed).

Each machine holds its own key and decrypts only the scopes it was encrypted to. On a Mac
that can hold one, the default key lives in the Secure Enclave and cannot be copied. Macs
on macOS older than 26, Macs without a Secure Enclave, installs without the helper, and
Linux all use a key file. The recovery key is separate: a passphrase-locked file you keep
outside the store.

`fastsecrets run` hands values to a program without ever printing them. The read path keeps
no plaintext cache, and no plaintext copy is kept anywhere by default. (On a Mac,
`FASTSECRETS_BACKEND=keychain` opts in to a login-keychain copy for other programs; see the
security model.) With a chip key, a small helper process stays running for your user while
you use secrets (on by default), and exits after 10 minutes without a read. Turn it off
with `fastsecrets chip-helper off`; see [fast chip reads](#fast-chip-reads-chip-helper).

## Install

Pick one. All three install `fastsecrets` with its helper scripts next to it (`install.sh`
tells you when its `bin` folder is not on your PATH yet).

```bash
# 1. Prebuilt release (macOS and Linux, arm64 and x86_64). Checks the sha256, never uses sudo.
curl -fsSL https://raw.githubusercontent.com/abe238/fastsecrets/main/install.sh | sh

# 2. Homebrew (macOS and Linux)
brew install abe238/tap/fastsecrets

# 3. From source with Cargo, then install the helper scripts next to the binary
cargo install fastsecrets && fastsecrets setup-libexec
```

`install.sh` installs into `~/.local` (`--prefix DIR` to change it, `--version vX.Y.Z` to pin
one). macOS 15 is the oldest system 1.0.0 was tested on; 1.1.0 was tested on macOS 27.3.
fastsecrets needs git. On Linux it needs `bash`, `git`, `perl` and `cmp` (the diffutils
package), which most systems have. It runs no `age` program: the binary reads and writes the store itself, so neither `age` nor
`age-plugin-se` has to be installed.

The Homebrew formula is pushed to the tap by hand after each release, so `brew install` may
lag the newest release for a while.

After `cargo install`, `fastsecrets setup-libexec` writes the helper scripts (built into the
binary) to `~/.cargo/libexec/fastsecrets/<version>/`. Run it again after every
`cargo install` upgrade. A `cargo install` has no chip helper, so its key is a key file.
Building 1.1.0 from source needs Rust 1.89 or newer.

**Upgrading:** `fastsecrets update` moves to the latest release the same way you installed
it: `brew upgrade` for Homebrew, `cargo install` plus `setup-libexec` for Cargo, and that
release's `install.sh` (sha256-checked) for the prebuilt tarball. `fastsecrets update --check`
only reports (exit 3 when a newer release exists). Your store and keys are not touched.
On 0.6.0, `fastsecrets update` installs the latest 1.x release, and 1.x does not read the 0.x
store: follow the
[upgrade page](https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md).
The crates.io package is published by this repository's release workflow through crates.io
trusted publishing, from the same tag as the prebuilt binaries (0.6.0 was the first, on
2026-12-06).

## 60-second quickstart

```bash
# a new store and a key for this machine
fastsecrets init
# prompts twice, hidden, or pipe it in
fastsecrets set OPENAI_API_KEY
# the program gets the key, fastsecrets prints nothing, add --mask in case the program does
fastsecrets run OPENAI_API_KEY -- python app.py
# names and scopes, never values
fastsecrets list
```

`init` creates `~/.fastsecrets/store` (a git repository, with a `format` file that marks it
as a store this version reads and a `.gitattributes` holding `* -text`, so that git never
changes a store file's line ends), a key at `~/.fastsecrets/key.txt` (a post-quantum Secure
Enclave key on a Mac that can hold one, else a post-quantum key file, mode 600), the
recipients list for the `all` scope, and a first commit. Nothing is copied into the login
keychain unless you opt in with `FASTSECRETS_BACKEND=keychain`. It never touches an existing
store: run again, it reports there is nothing to do. With a chip key, make the recovery key
next: `fastsecrets recovery init` (see [Machines](#machines)). When it makes a chip key,
`init` also says on standard error that a helper stays running and how to turn it off.

To use the store from more machines, give it a private git remote
(`git -C ~/.fastsecrets/store remote add origin URL && git -C ~/.fastsecrets/store push -u origin HEAD`)
and enroll each machine (below).

## How a read works, and why that is safe

- **One process, one decrypt per scope file.** `fastsecrets get` and `fastsecrets run` are a
  native Rust binary that decrypts the store itself. With a key file, the private-key step
  is Rust code in the binary. With a chip key, both private-key steps happen in the Secure
  Enclave: the ML-KEM-768 step through a small Swift helper, the P-256 step through
  Security.framework. It runs no `age` process, no plugin, no shell. A read that asks for
  five names costs one decrypt per scope file, the same as one name.
- **No plaintext cache on the read path.** `get` and `run` write no decrypted value to disk.
  Every call decrypts from the ciphertext again, and with a Secure Enclave key every call
  uses the chip. The chip helper that stays running (on by default) holds the chip key's
  handle, never a value or a file key. The only thing
  reads cache is a names-only index (which scope holds which name, macOS only), so a warm
  read decrypts one scope instead of all. (The macOS keychain cache below is a separate,
  bash-side feature that the native `get` and `run` never read. `get --copy` and a `run`
  with a website login spec are handed to the bash side, which reads it only under the
  opt-in `keychain` backend.)
- **Values never on command lines, and never on stdout with `run`.** `set` prompts or reads
  stdin, never an argument. `run` puts values into the program's environment (or on a file
  descriptor with `--fd`), then becomes the program with `execve`, so no process holding the
  values stays behind.
- **Fail closed.** A missing, empty, expired or ambiguous secret exits 1 and prints nothing;
  the program is not started with half of what it asked for. Each store file is checked
  before a key is used on it: a classic key's entry, an unknown entry type, a passphrase
  file or a header over 65,536 bytes is refused, and one refused file fails the whole read
  with a one-line reason. `get` and `run` check the files they read (`store/*.env.age`); the
  other commands that read the store check every store file, website logins included. With a chip key, every scope file is checked before the chip is
  asked at all. A classic key file is refused the same way. Nothing runs an `age` binary or
  plugin found on PATH: the bash side reads and writes store files through the binary.

## Speed

Every number in this table comes from one run of the released 1.1.0 and the released 0.6.0.
The 0.6.0 column reads 0.6.0's classic chip key, which had no helper, and the same post-quantum
key file as 1.1.0. The chip-key difference covers everything that changed between the two: the
key type, the helper and the build.

| Read, one name, p50 | 0.6.0 | 1.1.0 | 1.1.0 minus 0.6.0 |
|---|---|---|---|
| Chip key, helper running (the default), back to back | 9.46 ms | 13.30 ms | +3.84 ms |
| Chip key, helper running, after 2 s of rest | 15.30 ms | 18.23 ms | +2.93 ms |
| Chip key, `chip-helper off`, back to back | 9.46 ms | 17.54 ms | +8.08 ms |
| Key file, back to back | 3.04 ms | 1.97 ms | -1.07 ms |

Measured on an Apple M5 Pro with macOS 27.3 on 2026-12-31. Each number is the median of 306
reads back to back, or of 156 reads each after 2 s of rest, a new process per read. Method and
raw numbers:
[docs/pqc/evidence/t16-1.1.0/](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t16-1.1.0/).
The table is for a Mac. A read after a long idle is not in it.

The same test on 2026-12-09 gave 11.92 ms for a chip key on 1.0.0 and 8.36 ms on 0.6.0
([that run](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t16-rc/)). Both
versions were slower on December 31, on a newer macOS and a busier Mac. The cause was not
measured, so compare numbers only within one run.

1.1.0 is faster than 1.0.1 with a key file. Back to back, median of one `get`:

| Read with a key file | 1.0.1 | 1.1.0 |
|---|---|---|
| Linux cloud machine (x86-64), one scope | 0.98 ms | 0.72 ms |
| Linux cloud machine (x86-64), five scopes | 2.34 ms | 1.25 ms |
| M5 Pro, one scope | 3.04 ms | 2.96 ms |
| M5 Pro, five names from five scopes | 3.35 ms | 3.04 ms |

These numbers time the program another way, so they do not compare with the first table.
A Mac chip-key read does not use the faster code. Method and all cases:
[docs/pqc/evidence/v1.1.0/](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/v1.1.0/).

## Why not the macOS Keychain?

`securityd` is a resident daemon that holds the keychain unlocked while you are logged in.
fastsecrets decrypts from the store on every read: with a key file in the binary, with a
chip key in the Secure Enclave. With a chip key, a process of fastsecrets stays running by
default too: the chip helper, which holds only the key's handle, never a value (see
[fast chip reads](#fast-chip-reads-chip-helper)).

- **Prompts and hangs.** Login keychain access can raise an "allow access" or password
  dialog. An agent, an SSH session or a sandbox has no screen to answer it, so the call can
  hang. The native `get` and `run` never prompt.

| | macOS Keychain | fastsecrets key file | fastsecrets chip key |
|---|---|---|---|
| Where the unlocking key lives | your login password; the keychain stays unlocked while you are logged in | a key file on disk | inside the Secure Enclave, cannot be copied off |
| Same-user processes | can read values while unlocked, once allowed (items saved with `-A`, as the opt-in does, need no allow step) | can read the key file | can use the key, cannot take it away |
| Prompts or hangs | yes, without a screen | never | never (chip keys are made with no Touch ID or passcode prompt) |
| Linux | no | yes | no (Mac only) |
| Copies of each secret | a second copy to keep in sync | one encrypted store | one encrypted store |

The opt-in `FASTSECRETS_BACKEND=keychain` stays available for programs that read secrets from
the Keychain: writes and `load` also copy values into the login keychain (see the security
model). `get` and `run` never read that copy; only the bash side does, for `get --copy` and a
`run` with a website login.

## For agents and voice agents

An agent keeps everything it reads in a transcript, so the rule is that an agent never has a
value printed at it.

```bash
fastsecrets run --mask OPENAI_API_KEY -- python app.py
# another variable name
fastsecrets run --mask GH_TOKEN=GITHUB_TOKEN -- gh api user
# a website login
fastsecrets run --mask P=login:example.com U=login:example.com:username -- ./post.sh
# the names a repo committed
fastsecrets run --mask --env-file .fastsecrets -- npm test
```

<p align="center">
  <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/demo-masking.webp" width="880" alt="Terminal demo of --mask: fastsecrets run --mask DEMO_TOKEN starts a program that accidentally prints debug: token= followed by its key, and the output shows debug: token=[secret:DEMO_TOKEN] instead of the value.">
</p>

- **A committed env file says which secrets a command needs.** One `VAR=fastsecrets://NAME`
  per line, blank lines and `#` comments allowed:

  ```
  # .fastsecrets: names only, no values
  OPENAI_API_KEY=fastsecrets://OPENAI_API_KEY
  GH_TOKEN=fastsecrets://GITHUB_TOKEN
  ```

  `run --env-file FILE` reads it as if each line were a `VAR=NAME` SPEC (repeatable: a later
  file wins for the same VAR, a SPEC on the command line wins over every file; every name in
  the files is still read, all or nothing). Any other line, such as a literal value pasted
  by mistake, is refused with the file and line number and never echoed, and nothing is read
  or run (exit 2). Website logins go on the command line, not in the file. The file holds no values, so
  a repository can commit it. It does show which secret names the project uses, and it
  decides which of your secrets a command receives, so read one from a repository you do
  not trust before you run with it. (Different from `load --render`, which writes a file
  that does hold values.)
- **One `run` per step, every name in it.** A step that needs three keys asks for all three
  in one call. Separate calls cost separate process starts and, with a Secure Enclave key,
  separate chip operations. A website login spec
  (`VAR=login:SITE`) moves the whole call to the bash side, which is slower and reads each
  value separately; keep login specs out of a hot path.
- **`--mask`** replaces any secret value the program prints with `[secret:NAME]`. It turns
  on by itself in a shell that sets a known agent variable (`CLAUDECODE`, `CODEX_THREAD_ID`,
  `GEMINI_CLI`, `CURSOR_AGENT`, `OPENCODE`, `AI_AGENT`, ...) or `FASTSECRETS_AGENT=1`; pass it
  anyway. That detection is an environment check, a guardrail and never a security
  boundary: a shell without those variables is not recognized. Masking is a guard against
  an accidental echo, not a security boundary: an encoded form (base64, URL-encoded) is not
  recognized.
- **`get` is for scripts**: `v="$(fastsecrets get NAME)"`, or `fastsecrets get A B C` for
  `NAME=value` lines, all or nothing. Never run a bare `get` where an agent reads the output.
- **Run-only secrets.** `fastsecrets set NAME --run-only` marks a secret that an agent may
  use without it being printed. In a shell recognized as an agent's (the same check that
  turns on `--mask`), `get` (one name or several, all or nothing) and `get --copy` refuse
  it with exit 1 and a line pointing at `fastsecrets run NAME -- COMMAND`, and
  `load --render` refuses to write it to a file; `run`
  hands it to the command with masking on, and refuses `--no-mask` for it. `list` shows a
  `RUN_ONLY` column. An agent can add the mark and keeps it when it sets a new value; only
  the person removes it, with `fastsecrets set NAME --no-run-only` in their own terminal.
  A person's shell is unaffected. It is an environment check, so a guardrail and never a
  security boundary: an agent that unsets those variables gets past it, and a command that
  prints the value encoded (base64, say) or a value shorter than 6 bytes gets past
  masking.
- **Never** have a user type a value into an agent's chat or a command line. They run
  `fastsecrets set NAME` in their own terminal.
- **Deleting is for the person.** In a shell recognized as an agent's (the same check that
  turns on `--mask`), `rm`, `login rm`, `purge` and `edit --reencrypt` refuse with exit 1 and
  one line asking the person to run that command in their own terminal; nothing changes.
  So does `rekey`.
  `set` and `login set` still create and replace values there, except after a machine
  was removed from `recipients/` and before the person re-encrypts (that write would cut
  the machine off), and a write there leaves expired secrets in place where a person's
  write drops them. There is no option to skip the check. It guards against an agent
  deleting by mistake. It is an environment check, so a guardrail and never a security boundary: a shell without those variables is
  not recognized, and an agent that unsets them gets past it.

`skill/SKILL.md` is a ready-made skill with these rules. Link it into your agent's skills
folder, for example `ln -sfn "$PWD/skill" ~/.claude/skills/fastsecrets`. `AGENTS.md` has the
rules for coding agents working on this repository, and `llms.txt` a short index.

## Secure Enclave mode and software key mode

| | Secure Enclave key (a Mac that can hold one) | Key file (Linux, other Macs, or `--file`) |
|---|---|---|
| Key file at `~/.fastsecrets/key.txt` | a handle only this Mac's chip can use | the whole private key, mode 600 |
| A copy of the key file (backup, synced folder, stolen disk image) | decrypts nothing anywhere else | decrypts every scope it is a recipient of |
| Per-use prompt | none (no Touch ID or passcode, so jobs and agents work unattended) | none |
| With the screen locked | usable once the Mac was unlocked after it started | not affected |
| Survives a new logic board or a new Mac | no: that is what the recovery key is for | yes, if you copy the file |
| Public key | `age1tagpq1...` | `age1pq1...` |
| Store entries | ML-KEM-768 with P-256 | ML-KEM-768 with X25519 |

On a Mac, `key new` (and `init`) asks the chip helper whether this Mac can hold a
post-quantum chip key, which needs macOS 26 or newer and a Secure Enclave. If it cannot, the
key is a key file and one line says why: macOS older than 26, no Secure Enclave, or no helper
installed. `--file` asks for a key file outright. If something sits at the helper's path and
cannot start, `key new` stops with exit 1 and makes no key; the hidden check `fastsecrets
_chip`, which the packaging scripts use, answers `no: no helper installed at ...` in that one
case.

Tested so far: an Apple M5 Pro makes and reads chip keys, and the release workflow checks that
GitHub's Apple silicon macOS 26 machine can make them. GitHub's Intel macOS 26 machine, which
has no Secure Enclave, makes a key file. An Intel Mac with a T2 chip was not tested. Reads with the screen locked were
tested on the M5 (build 0a451df) through a two-minute lock, from a shell, a launchd job and
SSH, all served by the helper that stays running. Sleep and wake were tested on the same
build: every read was right before sleep, during dark wakes, after the wake with the screen
locked, and after login, with the helper on and off
([evidence](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t24-at-mac/)).
That build predates the helper default: its "on" reads used the old opt-in marker.
A restart was tested on a MacBook Air with the on-demand build and the helper on by default:
the first read after login is right and starts the helper again, and every read after it is
served ([evidence](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t24-air-restart/)).
Not tested: a read after a restart and before the first login; the test could not reach the
Mac then.

Stores are standard age files. Tested with stock age: key files with age 1.3.2 and 1.4.0;
chip keys with age 1.4.0 and age-plugin-se 0.3.0.

Only with the opt-in `keychain` backend does the login keychain hold copies of the values
(see the security model). `fastsecrets key` shows this machine's key and its kind; `fastsecrets key new [--file]`
makes one (`init` does this for you). The Secure Enclave protects against the key being
copied, not against a process on this Mac using it.

## Fast chip reads (`chip-helper`)

With a Secure Enclave key, a small helper program stays running for your user while you use
secrets, so a chip read does not start a helper of its own. This is on by default. It exits
after 10 minutes without a read. Turn it off and on in your own terminal: in an agent's shell `on` and `off`
refuse with one line and change nothing.

```bash
# on (the default) or off, whether a helper is running, why a read last went without it
fastsecrets chip-helper status
# turn it off: asks the helper to exit and removes its files
fastsecrets chip-helper off
# turn it back on
fastsecrets chip-helper on
```

- **What starts it:** a native `get` or `run` that reads with the chip key while no helper
  runs. A job of your own that reads with `get` or `run` on a schedule keeps it up while that
  job runs: a read every 5 minutes means it never exits.
- **What never starts it:** the hourly sync job, and every read a bash command makes (`load`,
  `list`, `verify`, `edit`, `export`, `get --copy` and the others read through the binary's
  `_decrypt`). Those reads use a helper that is already running, or start a helper for that
  one read, as with fast chip reads off. A read under `sudo` (as root) never starts it and
  never uses your helper: it starts a helper for that one read.
- **What runs:** one background process for your user. It answers only your own user on a
  socket in `run/` in the state folder. No login item, no launchd job.
- **What it costs:** while it runs it keeps this Mac's chip key loaded. The key still cannot
  leave the chip.
- **What it changes:** speed only (see [Speed](#speed)). It adds no protection (anything
  running as you can already ask the chip to decrypt), and a read gives the same result with
  it on or off. The one exception is a deadline: with `--deadline-ms`, a helper that does not
  answer in time can use up to a quarter of the time left (at most 250 ms) before the read
  starts its own helper, so a read whose own helper needs more than about three quarters of
  the time left can miss a deadline it would meet with the helper off. When anything about the
  helper is in doubt (a folder that fails its checks, a slow or wrong answer, another user's
  helper), that read starts its own helper as before; `status` shows why.
- **Turning it off:** `off` writes the marker `chip-helper.off` in the state folder, stops
  the helper, and removes the socket and the `run/` folder. A helper that cannot answer (a
  stopped process) exits on its own once it runs again; `off` says so, and running `off`
  again later removes what is left. Running `off` again also clears a file or a helper left
  by a read that was already under way when you ran it. If the state folder is wiped, fast
  chip reads are on again.

## Commands

```
fastsecrets init [--scope S] [--file]          create a store and this machine's key
fastsecrets run [--mask] [--fd N NAME] [--env-file FILE] [SPEC...] -- COMMAND
                                               COMMAND with secrets in its environment
fastsecrets get NAME [NAME...]                 print values (one name: the bare value)
fastsecrets get NAME --copy                    to the clipboard, cleared after 30 s
fastsecrets list [--scope S]                   names and scopes, never values
fastsecrets set NAME [--scope S] [--ttl 2h]    create or replace (prompts, or stdin)
fastsecrets set NAME --run-only                an agent may use it with run, never see it
fastsecrets rm NAME [--scope S]                delete (people only; also: delete, remove)
fastsecrets edit [--reencrypt] [--logins] [S]  edit a whole scope in $EDITOR (people only)
fastsecrets rekey                              re-encrypt the scopes this machine reads (people only)
fastsecrets purge                              drop secrets past their time limit (people only)
fastsecrets login set|get|list|rm              website logins
fastsecrets load [--no-pull] [--render PATH]   pull and verify; with FASTSECRETS_BACKEND=keychain fill the login keychain
fastsecrets sync install|remove|status|run     run load every hour (LaunchAgent or cron)
fastsecrets verify [--offline]                 is this machine's copy sound and current?
fastsecrets key [new [--file]]                 this machine's key
fastsecrets recovery init|test                 an offline, passphrase-locked recovery key
fastsecrets chip-helper on|off|status          fast chip reads: a helper that stays running (Mac)
fastsecrets export FILE.xlsx|.csv [--logins]   everything in plain text (people only)
fastsecrets log [NAME]                         access log, names only
fastsecrets log seal|verify                    seal the access log into the store; check it
fastsecrets update [--check]                   upgrade to the latest release (how you installed it)
fastsecrets help [COMMAND] | version | setup-libexec
```

SPEC for `run`: `NAME`, `VAR=NAME`, or `VAR=login:SITE[:FIELD]` (FIELD: password, username,
url, note). `--env-file FILE` adds the SPECs written in FILE as `VAR=fastsecrets://NAME` lines
(no logins); with it, a SPEC on the command line is optional. Exit codes: 0 success, 1 failure (missing, expired, refused), 2 usage error; `run`
exits with the program's status (126 / 127 when it cannot be executed / is not found).

`get`, `run`, `key`, `recovery`, `rekey` and `chip-helper` are answered by the binary.
Every other command, `get --copy`, and a `run` with a
website login are handed to the bash scripts in `<prefix>/libexec/fastsecrets/<version>/`,
found next to the binary itself and never on PATH.

## Environment variables

| Variable | Default | What |
|---|---|---|
| `FASTSECRETS_DIR` | `~/.fastsecrets/store` | the store (a git repository) |
| `FASTSECRETS_KEY` | `~/.fastsecrets/key.txt` | this machine's key |
| `FASTSECRETS_STATE_DIR` | `~/.fastsecrets/state` | access log, sync log, index; for fast chip reads, the marker `chip-helper.off` and the folder `run/` |
| `FASTSECRETS_BACKEND` | `age` | bash side: `age` reads the store; `keychain` (macOS opt-in) also keeps a login-keychain copy |
| `FASTSECRETS_AGENT` | unset | `1`: treat this shell as an agent's (masking on; editors, `export`, `recovery init`, `rm`, `login rm`, `purge`, `edit --reencrypt`, `rekey`, `set --no-run-only`, `chip-helper on`, `chip-helper off` and `log seal --restart` refused; run-only secrets never printed) |
| `FASTSECRETS_ALLOW_KEYCHAIN` | unset | `1`: let `load` fill the login keychain from a store outside the default path |
| `FASTSECRETS_KEYCHAIN` | login keychain | a keychain file for the cache (tests) |
| `FASTSECRETS_LOCK_WAIT` | `120` | seconds a write waits for another write to finish |
| `FASTSECRETS_COPY_SECONDS` | `30` | how long `--copy` leaves a value on the clipboard |
| `FASTSECRETS_TRACE` | unset | `1`: phase timings on stderr (names and times only) |
| `EDITOR` | `vi` | for `edit` |

An empty value counts as unset.

## Scopes

A scope is a recipients list. `store/<scope>.env.age` is encrypted only to the public keys in
`recipients/<scope>.txt`, so a machine outside that list cannot read it even while holding the
file. The boundary is cryptography, not convention or file permissions. `init` makes `all`;
make more by writing `recipients/<scope>.txt` and `fastsecrets set NAME --scope <scope>`. A
name lives in one scope only. Scope names use lowercase letters, digits, `_` and `-` only,
do not start with `-`, and are not a Windows device name (`con`, `prn`, `aux`, `nul`,
`com0` to `com9`, `lpt0` to `lpt9`). Any other name is refused with one line that names it.
In a store you pulled, rename such a store file and `recipients/NAME.txt` to a scope name
with `git mv`.
Website logins default to a scope named `mac` when the store
has one (a scope kept to your desktops), else to `all` while `all` reaches only this machine
(a recovery key aside). When `all` is shared with other machines, `login set` asks for
`--scope`, so a website password never lands on a server by default.

## Add, change, delete

`fastsecrets set NAME` prompts for the value twice (hidden) and never takes it as an argument,
because arguments are visible in `ps` and end up in shell history and transcripts. Piping
works: `printf '%s' "$TOKEN" | fastsecrets set NAME`. `--ttl 2h` (s m h d w, e.g. `1h30m`)
stops it being served after the limit on every machine. `--run-only` keeps it from being
printed in an agent's shell (see "For agents and voice agents"); setting a new value keeps
that mark, and `--no-run-only` removes it.

Each write validates first, re-encrypts, proves the result decrypts back, commits, pushes when
there is a remote, and refreshes this machine. Only one write runs at a time (a kernel file
lock), and a write that cannot be committed or pushed is undone on this machine. A machine
whose remote is read-only refuses writes up front.

Deleting is not revoking: rotate the secret at its source too. Old versions stay in git
history.

## Machines

**Enrolling a new machine** (a private key is never copied between machines):

```bash
# on the new machine: install fastsecrets, then make its key first, before the clone
# (prints the public key of this machine)
fastsecrets key new
git clone <your store remote> ~/.fastsecrets/store

# on a machine that can push, in your own terminal (an agent's shell refuses --reencrypt):
# add a "# name" line and the key to recipients/<scope>.txt
# required: the list does nothing until re-encrypted
fastsecrets edit --reencrypt <scope>

# back on the new machine
fastsecrets load && fastsecrets sync install && fastsecrets verify
```

`key new` goes first so that it makes `~/.fastsecrets` private (mode 700). If a clone made
that folder first, open to other users, `key new` tightens it and says so.

A server can pull with a read-only deploy key; it can then read but never rewrite the store.

**Removing a machine:** delete its lines from `recipients/*.txt` and run
`fastsecrets edit --reencrypt <scope>` for each scope, or `fastsecrets rekey` for every scope
this machine reads (it names any scope it cannot read: finish those from a machine that can),
in your own terminal (an agent's shell refuses both). It already read the current values,
and git history keeps every old ciphertext, so rotate the secrets at their source too.

**Changing keys (`rekey`):** the person runs `fastsecrets rekey` in their own terminal, on a
machine that reads the scopes to move and is still on their lists; an agent's shell refuses it. It re-encrypts every scope
this machine can read to the current recipients lists, in one step, and names each scope
moved, failed, not readable here, or changed during the run. A scope this machine cannot
read is finished from a machine that can, with `fastsecrets edit --reencrypt <scope>`.

- It makes one commit per store file, and one push each when there is a remote, so a scope
  with secrets and website logins gives two. If it stops in the middle, the files it already
  moved stay moved; run it again. Its own report and exit code say what moved.
- The limit: `rekey` does not protect what was already encrypted and pushed. Old files stay
  in the git history and on the remote under the old keys. If a value is believed exposed,
  replace it at its provider.
- When no recovery key is recorded and a recipients list it re-encrypted holds a chip key,
  it warns on standard error, and the exit code does not change:
  `fastsecrets rekey: warning: a chip key has no recovery key: if this Mac is lost, so is every scope it alone reads (fastsecrets recovery init)`.
- To change this machine's own key, run it twice. First add the new key to the lists, then
  `rekey`. Then switch the key file to the new key, remove the old key from the lists, and
  `rekey` again. A write never leaves a scope that this machine's current key cannot read,
  so one run cannot do both.

**Keeping machines current:** `fastsecrets sync install` runs `fastsecrets load` every hour (a
LaunchAgent labeled `com.fastsecrets.sync` on macOS, a cron line tagged `# fastsecrets-sync`
on Linux). With the opt-in `keychain` backend on a Mac, `load` also fills the login keychain
as a cache for other programs and prunes what the store no longer defines. `fastsecrets verify` reports a sync that stopped.
After upgrading a Mac from 1.1.0 or earlier, run `fastsecrets sync install` once: macOS can
stop the older job after an upgrade. The job of 1.1.1 starts through `/bin/sh`, so that an
upgrade does not change what macOS checks.

**The recovery key:** `fastsecrets recovery init`, in your own terminal (an agent's shell
refuses it), makes one extra post-quantum key and locks it with a passphrase that it makes
for you and shows once (`--own-passphrase` to type your own). The locked file goes to
`~/fastsecrets-pq-recovery-key.age` unless you pass `--out FILE`. You unlock the file once with the passphrase from your saved copy;
only then is its public half recorded in `recovery.pub` in the store and added to every
scope this machine can read, which are re-encrypted and pushed. A scope it cannot read is
named: finish it from a machine that can, with `fastsecrets edit --reencrypt <scope>`. From
then on every write keeps the recovery key on the list. Keep the file and the passphrase in
two different places. `fastsecrets recovery test FILE` proves they
still open every scope. `fastsecrets verify` fails when no recovery key is recorded
and a recipients list holds a chip key, and when a recovery key is recorded and a recipients
list lacks it (the lists of scopes this machine cannot read included). With only the file, the
passphrase and a copy of the store, stock age opens a scope (it asks for the passphrase):

```bash
age -d -i fastsecrets-pq-recovery-key.age store/all.env.age
```

Before it changes anything, `recovery init` checks that this machine can push to the store's
remote. That check was tried only with remotes on the same disk; SSH and HTTPS remotes are
not tried yet. Two behaviors to know:

- `recovery init` can end with exit 1 after all its work is pushed, when its last reading of
  the store finds something a late pull brought. Run it again with the same file: the second
  run finishes.
- A `recovery.pub` that a `.gitignore` rule matches stops every run, with git's own message,
  until the rule is removed.

## Security model

Protects against:

- A copied key file in Secure Enclave mode: the handle is useless off this Mac. (A backup
  or disk image also holds the login keychain, which caches values only if you opted in; see below.)
- A machine reading a scope it was not encrypted to, even with the file in hand.
- Values leaking by accident into transcripts, shell history, `ps` output, logs and commit
  messages: no value on a command line, `run` never prints, `--mask` catches an accidental
  echo, the access log records names only.
- A planted `age` or plugin on PATH: fastsecrets runs none. The bash side reads and writes
  store files through the binary, and the front door finds its helper scripts next to its own
  canonicalized executable, never on PATH.
- A store file of another kind: a classic key's entry, an unknown entry type or a header over
  the limit is refused before any key is tried, and the command stops.
- Silent corruption: every write proves its ciphertext decrypts back before replacing the old
  one, and `verify` checks recipients against ciphertext.
- An agent deleting by mistake: in a recognized agent shell, `rm`, `login rm`, `purge` and
  `edit --reencrypt` refuse and change nothing. This is a guardrail; see "Does NOT protect
  against".
- An agent printing a run-only secret by mistake: in a recognized agent shell `get`,
  `get --copy` and `load --render` refuse it and `run` masks it. Also a guardrail.
- A quiet edit of access-log lines that were already sealed and pushed. `set`, `rm`, `login`
  and `purge` add a seal to `audit-seals/<machine-id>.txt` in the store (the id is this machine's short
  host name and a random part), in the commit they
  push; `load` after a pull (the hourly sync) and `fastsecrets log seal` push it as its own
  commit. A seal is the log's length and its sha256 at that moment. `fastsecrets log verify`
  rechecks every seal of this machine, names the first one that no longer matches, counts the
  bytes not sealed yet, and says whether the seals here are exactly the copy last fetched
  from the remote. While the seals file in the checkout differs from that copy, no seal is
  written on top of it and `load` and `log seal` push nothing; the refusal prints the git
  command that puts the pushed copy back. Reads (`get`, `run`) never touch seals. Limits
  (including a seal line rewritten and pushed with git) under "Does NOT protect against".

Does NOT protect against:

- **The macOS keychain cache (opt-in, off by default).** With `FASTSECRETS_BACKEND=keychain` on a
  Mac, every write (`set`, `rm`, `edit`) and every `load` or hourly sync copies each value of
  the scopes this Mac reads into the login keychain (items readable by any app, `-A`), for
  programs that read secrets from the keychain. Those copies are protected by the keychain,
  not by the Secure Enclave key. The native `get` and `run` never read it. To keep it on for
  the sync job, add the variable to the LaunchAgent's `EnvironmentVariables` yourself and run
  `fastsecrets sync install`, which keeps it (since 1.1.1). By default nothing is copied anywhere.
- **Anything running as you.** A process in your account can run `fastsecrets`, use this
  machine's key, read the keychain cache, or edit the access log. The Secure Enclave stops the
  key being copied, not being used.
- **Editing the access log before it is sealed and pushed.** A seal shows that lines it
  covers changed after the seal was pushed. It cannot stop a program running as you (an
  agent with shell access included) from editing lines that are not sealed yet, or from
  editing the log and the seals together before they are pushed. The protection is the
  pushed copy on the remote, which `log verify` compares against the last fetch. It compares
  with the latest version only: anything that can push (this machine can) can also rewrite
  or add a seal line with git and push it (or commit it and let the next `set` push it),
  and only the history of `audit-seals/` (`git log -p`) shows it. A new `machine-id` in the state dir starts a new seals file:
  `log verify` checks only the current one, and the old file stays in the store and its
  history. If the log rotates twice between seals, the older seals can no longer be checked
  and fail; after you have looked, `fastsecrets log seal --restart` starts a new chain. It
  is refused in a recognized agent shell: an environment check, a guardrail and never a
  security boundary.
- **An agent that sets out to delete.** Agent detection reads environment variables
  (`CLAUDECODE`, `CODEX_THREAD_ID`, `FASTSECRETS_AGENT`, ...). An agent can unset them, overwrite a
  value with `set` (allowed on purpose), or change the store's files and git history
  directly. The refusal catches a mistaken command and nothing more. The same holds for
  run-only secrets: an agent that unsets the variables, reads the opt-in keychain cache with
  `security`, or runs a command that prints the value encoded gets the value.
- A program you hand a secret to: it holds the value, and can print or send it in any form.
- Software key mode at rest: the key file is the whole key; disk encryption is your
  protection.
- Revocation: deleting or re-encrypting does not invalidate a value anyone already read.
  Rotate at the source.
- Metadata: secret names are not encrypted in the index, the access log, the keychain cache
  or git history (values are). Anyone who can read the git remote sees names, sizes, history
  and public keys.
- Whoever can push to your store's remote: they can change ciphertext and recipients for
  every machine that syncs. Keep it private and protect the account.
- **Values that sat in a 0.x store.** Those files were encrypted to the 0.x keys, classic ones
  by default, and stay in that store's git history. Replace the values that live long.
- **The download check.** `install.sh` (which `fastsecrets update` runs for a tarball
  install) checks the tarball against a SHA-256 list from the same host as the tarball: it
  catches a broken download, not a release replaced at its source.

**The remaining risk: unaudited post-quantum code.** No outside party has audited the Rust
code that does the post-quantum math: the `ml-kem` crate 0.3.8, and the `x-wing` and `hpke`
code around it in the `age` crate 0.13.0. It runs on every write, on every read with a key
file (Linux, and Macs without a chip key), and for the recovery key. On those reads this
project's own code (`src/pq/hybrid.rs`, since 1.1.0) stands in for `x-wing` and `hpke`, so
that the key is prepared once per run. With a chip key, a read's private-key steps happen in
the Secure Enclave instead; joining their two results and opening the entry is Rust code of
this project. What it passes: the NIST ACVP and Wycheproof answers for ML-KEM-768 against the
exact pinned version, a cross-check against AWS-LC on random keys in both directions, a
comparison of `src/pq/hybrid.rs` with the age crate on good, damaged and malformed entries,
and round trips with stock age (`crates/assurance/`, `crates/core/tests/hybrid.rs`, and CI).
Tests show right answers. They do not show that nothing leaks.

**Timing.** The binary switches on the processor's data-independent-timing mode around its
secret-key work, where the processor has that mode: Apple silicon, and arm64 Linux where the
kernel reports it. Where it has none, the switch does nothing. The mode is on while the binary
encrypts or decrypts a store file, makes a key file, reads a key file, locks or unlocks the
recovery file, does the P-256 step of a chip read and then joins and opens its entry, and
hashes the key file for the names-only index. Nothing is claimed about the helper's ML-KEM
step or the Secure Enclave. Intel and AMD processors have no such switch a program can set.
On Linux the switch has run only on an emulated arm64 processor.

The timing test (T22) looks for a decapsulation time that depends on the ciphertext. No attack
was tried, and other processors were not measured.
- `ml-kem` 0.3.8, which 1.1.0 uses, has its runs on an M5 Pro with the mode on and on one Intel
  Xeon virtual machine, which has no such mode. Readings and the rule they were read by:
  [docs/pqc/evidence/v1.1.0/](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/v1.1.0/).
- `ml-kem` 0.3.4, used up to 1.0.1, passed on one M5 with the mode on and on one AMD EPYC 9354P
  in a hosted virtual machine, by rules committed before the runs. On the M5 the comparison of
  one fixed ciphertext against random ones failed without the mode, and the cause is not
  pinned. Readings:
  [docs/pqc/evidence/t22/](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t22/).

## Limits

- No outside audit yet. The post-quantum code passes the NIST and Wycheproof known answers
  and a cross-check against AWS-LC; see the [security model](#security-model).
- ML-KEM-768 with a 128-bit file key is below CNSA 2.0, and none of it is FIPS validated.
- The speed numbers come from one M5 Pro and one Linux cloud machine.
- Single-line values only (base64 a PEM key first). Names: `A-Z a-z 0-9 _`, not starting with a
  digit.
- A scope cannot be emptied by an edit: a scope with nothing in it is far more often a
  truncated edit than an intention.
- A store file's header holds at most 65,536 bytes. A recipients list too long for that is
  refused before anything is written.
- The bash side is bash 3.2 compatible (macOS `/bin/bash`).

## Building and testing

```bash
# unit, known-answer, CLI, run and front door tests
CARGO_BUILD_JOBS=4 cargo test
# the bash side, sandbox only
tests/bash/run-all.sh
# also the keychain, clipboard and chip tests
FASTSECRETS_TEST_SYSTEM=1 tests/bash/run-all.sh
# reader vs bash, byte for byte
tests/harness/differential.sh target/debug/fastsecrets
# the docs: markers, old names, links (--self-test proves each check can fail)
tests/docs-check.sh
# the upgrade page's commands against a 0.6.0 test store (stock age, tag v0.6.0)
FASTSECRETS_TEST_STOCK_BIN=/folder/with/stock/age tests/upgrade-page.sh target/debug/fastsecrets
```

Every test builds its own temp HOME, store, keys and state dir; none reads your real store,
key or keychain. `DESIGN.md` is the reader's contract. Releases are built by
`.github/workflows/release.yml`; see `RELEASE-CHECKLIST.md`. The same workflow publishes the
crate to crates.io with trusted publishing (a short-lived OIDC token from GitHub Actions; no
long-lived crates.io token is stored anywhere).

## License

Apache-2.0 (`LICENSE-APACHE`). `NOTICE` credits the projects parts of this one derive from:
[age-plugin-se](https://github.com/remko/age-plugin-se) (MIT, Remko Tronçon) for the ported Secure Enclave identity code, and [age](https://github.com/FiloSottile/age)
(BSD 3-Clause) for the armor port and the test vectors.
