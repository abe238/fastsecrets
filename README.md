<p align="center">
  <a href="https://fastsecrets.abediaz.ai">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/banner-dark.webp">
      <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/banner-light.webp" width="880" alt="fastsecrets: The fastest local secrets tool for agents.">
    </picture>
  </a>
</p>

<p align="center">
  <strong>Encrypted secrets for people and AI agents, fast enough for a voice agent's hot path.</strong>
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
  <a href="https://secrets-index.abediaz.ai">Benchmark</a> ·
  <a href="https://fastsecrets.abediaz.ai/story/">Story</a>
</p>

<p align="center">
  <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/demo-quickstart.webp" width="880" alt="Terminal demo: fastsecrets init --file creates a key and a store; echo sk-demo-not-a-real-key piped into fastsecrets set DEMO_TOKEN; fastsecrets list shows DEMO_TOKEN in scope all; fastsecrets run --mask DEMO_TOKEN starts a shell that prints DEMO_TOKEN is set, without the value ever being printed.">
</p>

One store, many machines. Each secret lives in a file encrypted with
[age](https://github.com/FiloSottile/age), a small, widely used open-source file encryption tool,
in a git repository you own. Each machine holds its own key (inside the Secure Enclave
on a Mac) and decrypts only the scopes it was encrypted to. Reads are a single native call
with no daemon (unless you turn on [fast chip reads](#fast-chip-reads-chip-helper)) and no
plaintext cache of their own, and `fastsecrets run` hands values to a program without ever
printing them. No plaintext copy is kept anywhere by default. (On a
Mac, `FASTSECRETS_BACKEND=keychain` opts in to a login-keychain copy for other programs; see
the security model.)

<p align="center">
  <a href="https://secrets-index.abediaz.ai/#machine=m5&op=get1&mode=software">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/bars-dark.webp">
      <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/bars-light.webp" width="880" alt="Read time on an Apple M5 Pro, median milliseconds. Read one secret with a key file: fastsecrets 3.24 ms, fnox 6.74, fnox daemon 7.93, sops 12.82. Read five secrets with the key in the Secure Enclave chip: fnox daemon with a plaintext cache 8.00 ms, fastsecrets 9.06, fnox on the same chip with no cache 61.26.">
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://secrets-index.abediaz.ai/#machine=m5&op=get1&mode=software">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/machines-dark.webp">
      <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/machines-light.webp" width="880" alt="Read one secret with a key file, median milliseconds, each machine on its own scale. Apple M5 Pro: fastsecrets 3.24, fnox 6.74, fnox daemon 7.93, sops 12.82. MacBook Air M4: 2.92, 5.88, 7.18, 11.62. Linux VPS, 8 cores: 1.59, 11.59, 12.77, 36.64. fastsecrets wins every paired comparison in software mode: 39 of 39 on the M5, 41 of 41 on the Air and on the Linux VPS.">
    </picture>
  </a>
</p>

<p align="center"><sub>Medians from the public <a href="https://secrets-index.abediaz.ai">secrets-index</a> benchmark. Click a chart for the interactive leaderboard; the qualifiers are under <a href="#why-it-is-fast-and-why-that-is-safe">Why it is fast</a>.</sub></p>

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
one). The prebuilt macOS binaries need macOS 14 or newer; on an older Mac, build from source. The write side needs [age](https://github.com/FiloSottile/age) 1.3 or newer and git:
`brew install age age-plugin-se` on a Mac ([age-plugin-se](https://github.com/remko/age-plugin-se) gives you a Secure Enclave key),
git and age 1.3+ on Linux (many distributions still package an older age; the
[age releases](https://github.com/FiloSottile/age/releases) have static binaries). `get` and
`run` need neither.

After `cargo install`, `fastsecrets setup-libexec` writes the helper scripts (built into the
binary) to `~/.cargo/libexec/fastsecrets`. Run it again after every `cargo install` upgrade.

**Upgrading:** `fastsecrets update` moves to the latest release the same way you installed
it: `brew upgrade` for Homebrew, `cargo install` plus `setup-libexec` for Cargo, and that
release's `install.sh` (sha256-checked) for the prebuilt tarball. `fastsecrets update --check`
only reports (exit 3 when a newer release exists). Your store and keys are not touched.
The crates.io package is published by this repository's release workflow through crates.io
trusted publishing, from the same tag as the prebuilt binaries.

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

`init` creates `~/.fastsecrets/store` (a git repository), a key at `~/.fastsecrets/key.txt`
(a Secure Enclave key on a Mac with age-plugin-se, else a plain age key file, mode 600), the
recipients list for the `all` scope, and a first commit. Nothing is copied into the login
keychain unless you opt in with `FASTSECRETS_BACKEND=keychain`. It never touches an existing store:
run again, it reports there is nothing to do.

To use the store from more machines, give it a private git remote
(`git -C ~/.fastsecrets/store remote add origin URL && git -C ~/.fastsecrets/store push -u origin HEAD`)
and enroll each machine (below).

## Why it is fast, and why that is safe

- **One process, one decrypt per scope file.** `fastsecrets get` and `fastsecrets run` are a
  native Rust binary that decrypts the store itself, X25519, post-quantum hybrid and Secure
  Enclave keys included. It runs no `age` process, no plugin, no shell. A read that asks for
  five names costs one decrypt per scope file, the same as one name.
- **No daemon unless you ask for one, no plaintext cache on the read path.** `get` and `run`
  keep nothing resident between calls, unless you turn on
  [fast chip reads](#fast-chip-reads-chip-helper), and they write no decrypted value to
  disk. Every call decrypts from the ciphertext again, and with a Secure Enclave key every
  call uses the chip. The only thing
  they cache is a names-only index (which scope holds which name, macOS only), so a warm
  read decrypts one scope instead of all. (The macOS keychain cache below is a separate,
  bash-side feature that the native `get` and `run` never read. `get --copy` and a `run`
  with a website login spec are handed to the bash side, which reads it only under the
  opt-in `keychain` backend.)
- **Values never on command lines, and never on stdout with `run`.** `set` prompts or reads
  stdin, never an argument. `run` puts values into the program's environment (or on a file
  descriptor with `--fd`), then becomes the program with `execve`, so no process holding the
  values stays behind.
- **Fail closed.** A missing, empty, expired or ambiguous secret exits 1 and prints nothing;
  the program is not started with half of what it asked for. The native reader never runs
  an `age` binary or plugin found on PATH. (The bash side, which every write, `get --copy`
  and a `run` with a website login go through, runs the `age` and `age-plugin-se` it finds
  on PATH.)

<p align="center">
  <a href="https://fastsecrets.abediaz.ai/#how">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/read-path-dark.webp">
      <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/read-path-light.webp" width="880" alt="Two read paths side by side. fastsecrets get is one native process (run takes the same path): process start, read key and scopes, the names-only index, decrypt in-process with no age binary, value out plus an access log line; 3.24 ms get1 median on the M5 with a software key, 9.05 ms with the Secure Enclave. The old bash reader starts bash, lists scopes, spawns age -d per scope, lets age decrypt the whole scope and finds the line with awk; 32.07 ms. Bars below compare get1 medians: software key fastsecrets 3.24, fnox 6.74, fnox daemon 7.93, sops 12.82, the old bash reader 32.07, pass 41.86; Secure Enclave fnox daemon with its cache 8.00, fastsecrets 9.05, fnox 17.90, sops 25.68.">
    </picture>
  </a>
</p>

The numbers are in the benchmark [secrets-index](https://github.com/abe238/secrets-index).
Read them with the benchmark's qualifiers:

1. Results are per measured operation, and there is no dump row; the counts are for the
   default build.
2. "Software" mode means an unencrypted key file at rest plus a names-only index.
3. Secure Enclave numbers are compared with the cache-free field (fnox, sops), with fnox's
   plaintext-cache daemon row shown beside them.

## Why not the macOS Keychain?

The benchmark keeps the Keychain as a reference row. Software mode read faster than it on
every Keychain comparison, on both Macs. Chip mode is slower than the Keychain (9.05 vs 6.64 ms for one read, 93.25 vs 24.97 ms when
20 separate programs read at the same moment on the M5), because
`securityd` is a resident daemon holding the keychain unlocked, while fastsecrets goes to the
chip on every read.

- **Speed.** Each Keychain read spawns `security` and makes a call to `securityd`. Median
  milliseconds, M5: one read 6.64 (Keychain) vs 3.24 (software) and 9.05 (chip); a missing
  name 8.18 vs 3.02; 20 separate programs at once 24.97 vs 8.31. Air: one read 6.31 vs 2.92. The
  benchmark read a separate keychain file through `security`, not the login keychain, to
  avoid GUI prompts; a real login keychain should be no faster and can prompt. The earlier
  bash tool's own Keychain copy took 40.53 ms per read on the M5, mostly bash start and
  script loading before `security` ran (not timed separately).
- **Prompts and hangs.** Login keychain access can raise an "allow access" or password
  dialog. An agent, an SSH session or a sandbox has no screen to answer it, so the call can
  hang. The native `get` and `run` never prompt.

| | macOS Keychain | fastsecrets software | fastsecrets chip |
|---|---|---|---|
| One read (M5) | 6.64 ms | 3.24 ms | 9.05 ms |
| Where the unlocking key lives | your login password; the keychain stays unlocked while you are logged in | a key file on disk | inside the Secure Enclave, cannot be copied off |
| Same-user processes | can read values while unlocked, once allowed (items saved with `-A`, as the opt-in does, need no allow step) | can read the key file | can use the key, cannot take it away |
| Prompts or hangs | yes, without a screen | never | never (`key new` makes the key with `--access-control none`) |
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
  separate chip operations that queue behind each other. A website login spec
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
  security boundary: an agent that unsets those variables gets past it, a command that
  prints the value encoded (base64, say) or a value shorter than 6 bytes gets past
  masking, and a machine still on 0.4 ignores the mark.
- **Never** have a user type a value into an agent's chat or a command line. They run
  `fastsecrets set NAME` in their own terminal.
- **Deleting is for the person.** In a shell recognized as an agent's (the same check that
  turns on `--mask`), `rm`, `login rm`, `purge` and `edit --reencrypt` refuse with exit 1 and
  one line asking the person to run that command in their own terminal; nothing changes.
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

| | Secure Enclave (Mac with age-plugin-se) | Software key (Linux, or `--file`) |
|---|---|---|
| Key file at `~/.fastsecrets/key.txt` | a handle only this Mac's chip can use | the whole private key, mode 600 |
| A copy of the key file (backup, synced folder, stolen disk image) | decrypts nothing anywhere else | decrypts every scope it is a recipient of |
| Per-use prompt | none (`--access-control none`, so jobs and agents work unattended) | none |
| Survives a new logic board or a new Mac | no: that is what the recovery key is for | yes, if you copy the file |
| Public key | `age1tag1...`, which age 1.3+ encrypts to with no plugin | `age1...` |

Only with the opt-in `keychain` backend does the login keychain hold copies of the values
(see the security model). `fastsecrets key` shows this machine's key and its kind; `fastsecrets key new [--file]`
makes one (`init` does this for you). The Secure Enclave protects against the key being
copied, not against a process on this Mac using it.

## Fast chip reads (`chip-helper`)

With a Secure Enclave key, every chip read starts a small helper program that loads the key
and asks the chip. Fast chip reads, off by default, let that helper stay running for your
user instead, so a read skips starting it. Turn it on and off in your own terminal: in an
agent's shell `on` and `off` refuse with one line and change nothing.

```bash
# turn it on (needs a chip key on this Mac); prints what it costs
fastsecrets chip-helper on
# on or off, whether a helper is running and answers, why a read last went without it
fastsecrets chip-helper status
# turn it off: asks the helper to exit and removes its files
fastsecrets chip-helper off
```

- **What runs:** one background process for your user. It starts with your next chip read,
  answers only your own user on a socket in `run/` in the state folder, and exits after 10
  minutes without a read. No login item, no launchd job.
- **What it costs:** while it runs it keeps this Mac's chip key loaded. The key still cannot
  leave the chip.
- **What it changes:** speed only. It adds no protection (anything running as you can
  already ask the chip to decrypt), and a read gives the same result with it on or off. When
  anything about the helper is in doubt (a folder that fails its checks, a slow or wrong
  answer, another user's helper), that read starts its own helper as before; `status` shows
  why.
- **Turning it off:** `off` removes the marker, stops the helper, and removes the socket and
  the `run/` folder. A helper that cannot answer (a stopped process) exits on its own once it
  runs again; `off` says so, and running `off` again later removes what is left. Running
  `off` again also clears a file or a helper left by a read that was already under way when
  you ran it.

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

`get`, `run`, `key`, `recovery` and `chip-helper` are answered by the binary. Every other
command, `get --copy`, and a `run` with a website login are handed to the bash scripts in
`<prefix>/libexec/fastsecrets/`, found next to the binary itself and never on PATH.

## Environment variables

| Variable | Default | What |
|---|---|---|
| `FASTSECRETS_DIR` | `~/.fastsecrets/store` | the store (a git repository) |
| `FASTSECRETS_KEY` | `~/.fastsecrets/key.txt` | this machine's key |
| `FASTSECRETS_STATE_DIR` | `~/.fastsecrets/state` | access log, sync log, index; for fast chip reads, the marker `chip-helper.on` and the folder `run/` |
| `FASTSECRETS_BACKEND` | `age` | bash side: `age` reads the store; `keychain` (macOS opt-in) also keeps a login-keychain copy |
| `FASTSECRETS_AGENT` | unset | `1`: treat this shell as an agent's (masking on; editors, `export`, `recovery init`, `rm`, `login rm`, `purge`, `edit --reencrypt`, `set --no-run-only`, `chip-helper on` and `chip-helper off` refused; run-only secrets never printed) |
| `FASTSECRETS_ALLOW_KEYCHAIN` | unset | `1`: let `load` fill the login keychain from a store outside the default path |
| `FASTSECRETS_KEYCHAIN` | login keychain | a keychain file for the cache (tests) |
| `FASTSECRETS_LOCK_WAIT` | `120` | seconds a write waits for another write to finish |
| `FASTSECRETS_COPY_SECONDS` | `30` | how long `--copy` leaves a value on the clipboard |
| `SECRETS_FAST_AGE` | unset | absolute path of an `age` binary for key types the reader cannot use natively |
| `FASTSECRETS_TRACE` | unset | `1`: phase timings on stderr (names and times only) |
| `EDITOR` | `vi` | for `edit` |

An empty value counts as unset.

## Scopes

A scope is a recipients list. `store/<scope>.env.age` is encrypted only to the public keys in
`recipients/<scope>.txt`, so a machine outside that list cannot read it even while holding the
file. The boundary is cryptography, not convention or file permissions. `init` makes `all`;
make more by writing `recipients/<scope>.txt` and `fastsecrets set NAME --scope <scope>`. A
name lives in one scope only. Website logins default to a scope named `mac` when the store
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
# on the new machine: install fastsecrets and age, then
git clone <your store remote> ~/.fastsecrets/store
# prints the public key of this machine
fastsecrets key new

# on a machine that can push, in your own terminal (an agent's shell refuses --reencrypt):
# add a "# name" line and the key to recipients/<scope>.txt
# required: the list does nothing until re-encrypted
fastsecrets edit --reencrypt <scope>

# back on the new machine
fastsecrets load && fastsecrets sync install && fastsecrets verify
```

A server can pull with a read-only deploy key; it can then read but never rewrite the store.

**Removing a machine:** delete its lines from `recipients/*.txt` and run
`fastsecrets edit --reencrypt <scope>` for each scope, in your own terminal (an agent's shell
refuses it). It already read the current values, and
git history keeps every old ciphertext, so rotate the secrets at their source too.

**Keeping machines current:** `fastsecrets sync install` runs `fastsecrets load` every hour (a
LaunchAgent labeled `com.fastsecrets.sync` on macOS, a cron line tagged `# fastsecrets-sync`
on Linux). With the opt-in `keychain` backend on a Mac, `load` also fills the login keychain
as a cache for other programs and prunes what the store no longer defines. `fastsecrets verify` reports a sync that stopped.

**The recovery key:** `fastsecrets recovery init` (in your own terminal) makes one extra key,
locked with a passphrase, adds it to every scope, and re-encrypts. Move the file off your
machines. `fastsecrets recovery test FILE` proves it still opens every scope. With only the
file, the passphrase and a copy of the store: `age -d -i fastsecrets-recovery-key.age store/all.env.age`.

## Security model

<p align="center">
  <a href="https://fastsecrets.abediaz.ai/#security">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/architecture-dark.webp">
      <img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/architecture-light.webp" width="880" alt="Architecture of fastsecrets. A coding agent and a voice agent call fastsecrets run --mask, the native Rust reader, which has no daemon (unless fast chip reads are turned on) and no plaintext cache. It reads ciphertext from the scope files in a git repo, decrypts in-process with this machine's key (a software key file, mode 600, or a Secure Enclave key that stays in the chip) and hands values to your command in its environment, nothing printed. The bash tools for set, edit and init encrypt with age and commit. Dashed lines: git push and pull to a private git remote, and load with an hourly sync to other machines, each with its own key. Each scope is encrypted only to the keys in recipients/&lt;scope&gt;.txt.">
    </picture>
  </a>
</p>

Protects against:

- A copied key file in Secure Enclave mode: the handle is useless off this Mac. (A backup
  or disk image also holds the login keychain, which caches values only if you opted in; see below.)
- A machine reading a scope it was not encrypted to, even with the file in hand.
- Values leaking by accident into transcripts, shell history, `ps` output, logs and commit
  messages: no value on a command line, `run` never prints, `--mask` catches an accidental
  echo, the access log records names only.
- A planted `age` or plugin on PATH, for the native `get` and `run`: the reader never
  searches PATH, and the front door finds its helper scripts next to its own canonicalized
  executable. The bash side (writes, `get --copy`, a `run` with a website login) does use
  the `age` on PATH; see "Does NOT protect against".
- Silent corruption: every write proves its ciphertext decrypts back before replacing the old
  one, and `verify` checks recipients against ciphertext.
- An agent deleting by mistake: in a recognized agent shell, `rm`, `login rm`, `purge` and
  `edit --reencrypt` refuse and change nothing. This is a guardrail; see "Does NOT protect
  against".
- An agent printing a run-only secret by mistake: in a recognized agent shell `get`,
  `get --copy` and `load --render` refuse it and `run` masks it. Also a guardrail.
- A quiet edit of access-log lines that were already sealed and pushed. `set`, `rm`, `login`
  and `purge` add a seal to `audit-seals/<machine-id>.txt` in the store, in the commit they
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
  the sync job, add the variable to the LaunchAgent's `EnvironmentVariables` yourself:
  `sync install` does not carry it into the job. By default nothing is copied anywhere.
- **A planted `age` on PATH, on the bash side.** Writes, `load`, `get --copy` and a `run`
  with a website login run the `age` and `age-plugin-se` found on PATH (plus
  `/opt/homebrew/bin` and `/usr/local/bin`). A process that can change your PATH can
  change what they run.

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
  or git history (values are).
- Whoever can push to your store's remote: they can change ciphertext and recipients for
  every machine that syncs. Keep it private and protect the account.

## Limits

- Single-line values only (base64 a PEM key first). Names: `A-Z a-z 0-9 _`, not starting with a
  digit.
- A scope cannot be emptied by an edit: a scope with nothing in it is far more often a
  truncated edit than an intention.
- Not post-quantum by default. age and the Secure Enclave plugin offer post-quantum keys, but
  age will not mix them with classic ones, so every machine and the recovery key would have
  to move together. The reader reads post-quantum software keys.
- The bash side is bash 3.2 compatible (macOS `/bin/bash`).

## Building and testing

```bash
# unit, known-answer, CLI, run and front door tests
CARGO_BUILD_JOBS=4 cargo test
# the bash side, needs age, sandbox only
tests/bash/run-all.sh
# also the keychain, clipboard and chip tests
FASTSECRETS_TEST_SYSTEM=1 tests/bash/run-all.sh
# reader vs bash, byte for byte
tests/harness/differential.sh target/debug/fastsecrets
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
