fastsecrets 1.1.0, released December 31, 2026

# Post-quantum encrypted secrets *for people and AI agents.*

Your AI agent can use your passwords without ever seeing them. The key never shows up in its chat, its memory or its logs. And every secret is locked with post-quantum encryption, so a copy stolen today is built to stay locked when quantum computers arrive.

One store, many machines, in a git repository you own. Each secret is a file encrypted with [age](https://github.com/FiloSottile/age)'s post-quantum hybrids: ML-KEM-768 with X25519 for key files, ML-KEM-768 with P-256 for Mac chip keys. It reads and writes nothing else.

On 1.1.0 a chip-key read takes 13.30 ms, 3.84 ms more than 0.6.0's classic chip key (helper on, back to back, one M5 Pro). A key-file read, timed the same way, takes 1.97 ms, against 3.04 ms on 0.6.0. On a Linux server, 1.1.0 cut a read across five scopes from 2.34 to 1.25 ms. Details.

**Coming from 0.x?** 1.x uses a new store. Move your secrets with the [upgrade page](https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md).

```
curl -fsSL https://raw.githubusercontent.com/abe238/fastsecrets/main/install.sh | sh
```

Prebuilt for macOS and Linux, arm64 and x86_64. Checks the sha256. Never uses sudo.

```
brew install abe238/tap/fastsecrets
```

macOS and Linux.

```
cargo install fastsecrets && fastsecrets setup-libexec
```

From source. Run setup-libexec again after every upgrade.

   Install See the numbers [Read the story](https://fastsecrets.abediaz.ai/story/)        

**Read one name**, 1.1.0 beside 0.6.0. Apple M5 Pro, back to back, median; 1.1.0's chip helper on (0.6.0 had none). A shorter bar is faster.

- chip key, 1.1.0: 13.30 ms
- chip key, 0.6.0: 9.46 ms
- key file, 1.1.0: 1.97 ms
- key file, 0.6.0: 3.04 ms

Medians of 306 reads, a new process per read, on one Apple M5 Pro with macOS 27.3, December 31, 2026. Mac only. The method is in "What a read costs."

0.6.0 and earlier: classic encryption by default, not post-quantum. 1.x cannot read their stores ([upgrade page](https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md)).

**Read one secret** with a key file. Apple M5 Pro, 0.x. A shorter bar is faster.

- fastsecrets: 3.24 ms
- fnox: 6.74 ms
- fnox daemon: 7.93 ms
- sops: 12.82 ms

**Read five secrets** with the key in the Secure Enclave chip. Apple M5 Pro, 0.x. A shorter bar is faster.

- fnox daemon, plaintext cache: 8.00 ms
- fastsecrets: 9.06 ms
- fnox, same chip, no cache: 61.26 ms

Medians from our public benchmark, secrets-index, which measured a 0.x build (the Mac rows ran 0.3.1). The details are in "What a read costs" under 0.6.0.

## Agents remember everything. Including your API keys, secrets and personal information.

An agent saves everything it reads in a transcript. If it reads a key once, the key stays there. It stays in the log, in the context window and in later messages.

The usual leaks are boring. A value typed into chat. A key passed as an argument, where `ps` and shell history can see it. A debug line that echoes the environment. A commit that carries a `.env`.

Then there is speed. Our first tool, a bash script, took about 32 ms to read one secret. That is a third of a blink, and for one read nobody notices. It adds up when an agent reads secrets on every step of a long task, or when a voice agent has a person waiting on every turn. In the same benchmark, fastsecrets 0.x did that read in about 3 ms.

### Transcripts

Whatever an agent reads, it keeps. So the agent should never read a value.

### Command lines

Arguments show up in `ps`, shell history and logs. So a value never goes in one.

### Latency

Tens of milliseconds per read, on every step, adds up. So a read has to cost a few.

## What a read costs.

1.1.0 costs more time on the chip than 0.6.0 and less with a key file. Here is every number, from one run on one Mac.

### A chip-key read costs 3.84 ms more than on 0.6.0. A key-file read is faster.

**Read, one name, median (p50), Apple M5 Pro**

| read | 0.6.0 | 1.1.0 | 1.1.0 minus 0.6.0 |
| --- | --- | --- | --- |
| Chip key, helper running (the default), back to back | 9.46 ms | 13.30 ms | +3.84 ms |
| Chip key, helper running, after 2 s of rest | 15.30 ms | 18.23 ms | +2.93 ms |
| Chip key, `chip-helper off`, back to back | 9.46 ms | 17.54 ms | +8.08 ms |
| Key file, back to back | 3.04 ms | 1.97 ms | -1.07 ms |

One run of the released 1.1.0 and the released 0.6.0, on one Apple M5 Pro with macOS 27.3, December 31, 2026. Each number is the median of 306 reads back to back, or of 156 reads each after 2 s of rest, a new process per read. The 0.6.0 column reads 0.6.0's classic chip key, which had no helper, and the same post-quantum key file as 1.1.0. The table is for a Mac: Linux reads and a read after a long idle are not in it. Method and raw numbers: [docs/pqc/evidence/t16-1.1.0/](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t16-1.1.0/). The same test on December 9 gave 11.92 ms for a chip key on 1.0.0 and 8.36 ms on 0.6.0 ([that run](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t16-rc/)). Both versions were slower on December 31, on a newer macOS and a busier Mac; we did not measure why. Compare numbers only within one run.

### 1.1.0 beside 1.0.1: key-file reads are faster, most of all on Linux.

1.1.0 prepares the post-quantum key once per run instead of once per scope, and it finds a name faster in a large scope. A newer version of the `ml-kem` library does the math. On Linux it also skips a list of names that only a Mac uses.

**Read with a key file, median**

| read | 1.0.1 | 1.1.0 |
| --- | --- | --- |
| Linux cloud server, one scope | 0.98 ms | 0.72 ms |
| Linux cloud server, five scopes | 2.34 ms | 1.25 ms |
| Linux cloud server, one 1.2 MB scope | 15.9 ms | 4.0 ms |
| M5 Pro, one scope | 3.04 ms | 2.96 ms |
| M5 Pro, five names from five scopes | 3.35 ms | 3.04 ms |
| M5 Pro, one 1.2 MB scope | 8.68 ms | 7.67 ms |

Each pair ran back to back, a new process per read, start-up included, on December 31, 2026. The Linux machine is an x86-64 cloud server. This run times the whole program its own way, so compare 1.1.0 with 1.0.1 here, and not with the table above. A Mac chip-key read does not use the new code. Method and all cases: [docs/pqc/evidence/v1.1.0/](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/v1.1.0/).

With a chip key, a small helper stays running for your user while you use secrets, so a chip read does not start a helper of its own. It is on by default, holds the key's handle and never a value, and exits after 10 minutes without a read. `fastsecrets chip-helper off` turns it off ([fast chip reads](https://fastsecrets.abediaz.ai/docs/#chip-helper)).

Our public cross-tool benchmark, secrets-index, measured 0.x and has not been rerun on 1.x. Its results are under 0.6.0.

0.6.0 and earlier: classic encryption by default, not post-quantum. 1.x cannot read their stores ([upgrade page](https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md)). These are secrets-index results for a 0.x build (the Mac rows ran 0.3.1).

### 0.x: fastest with a key file. Fastest with the Secure Enclave chip and no plaintext cache.

We built a public benchmark called secrets-index. We ran it on an Apple M5 Pro, a MacBook Air (M4) and a Linux server. Each tool is compared in its own key mode, operation by operation. We publish every timed run, so you can reproduce our math.

### With a key file, 0.x wins every paired comparison on all three machines. No ties. No losses.

**Software mode, one secret, median, 0.x**

| machine | fastsecrets | fnox | fnox daemon | sops | paired comparisons won |
| --- | --- | --- | --- | --- | --- |
| Apple M5 Pro | 3.24 ms | 6.74 ms | 7.93 ms | 12.82 ms | 39 of 39 |
| MacBook Air, M4 | 2.92 ms | 5.88 ms | 7.18 ms | 11.62 ms | 41 of 41 |
| Linux VPS, 8 cores | 1.59 ms | 11.59 ms | 12.77 ms | 36.64 ms | 41 of 41 |

Each row is its own machine. The benchmark does not compare machines with each other.

### With the Secure Enclave chip, 0.x is the fastest of the tools that use the chip on every read and keep no plaintext in memory.

A Secure Enclave key, no prompt. It wins 25 of 25 comparisons against that field: fnox and sops.

**Chip mode, median, 0.x**

| machine and read | fastsecrets | fnox, chip, no cache | fnox daemon (plaintext cache) |
| --- | --- | --- | --- |
| M5, one secret | 9.05 ms | 17.90 ms | 8.00 ms |
| M5, five secrets | 9.06 ms | 61.26 ms | 8.00 ms |
| Air, one secret | 8.54 ms | 16.27 ms | 7.15 ms |
| Air, five secrets | 8.55 ms | 55.99 ms | 7.17 ms |

**The architecture decision we made in 0.x.**

fnox's daemon beats our chip reads by about 1 ms, by holding every decrypted secret in memory as plain text until it stops, and answering without touching the chip.

We chose not to do that. fastsecrets goes to the chip on every read and keeps nothing decrypted between calls. That costs about 1 to 2 ms per call, and one call can read many secrets: five names cost the same 9 ms as one. The gap grows to about 73 ms only when 20 separate programs each ask the chip at the same moment, because their requests wait in line. We think that is the right price for no plaintext sitting in a long-lived process.

**Research footnote:** fnox's daemon beats our chip reads by about 1 ms on the M5 (+1.04 ms) and 1.5 ms on the Air (+1.48 ms). It beats our chip mode on 7 of 9 ops. With no cache time limit configured (fnox v1.50.0), the daemon holds every decrypted secret in memory as plain text until it stops, and answers without touching the chip. Per measured op; there is no dump row; counts are for the default build. "Software" means an unencrypted key file at rest plus a names-only index. Chip numbers are compared with the cache-free field (fnox, sops), with fnox's plaintext-cache daemon row shown beside them. Medians of session medians.

These 0.x tables and the 1.1.0 runs use different methods and builds, so their numbers do not compare.

[Every table, every non-win, every raw attempt](https://fastsecrets.abediaz.ai/benchmark/), or straight to [secrets-index](https://github.com/abe238/secrets-index).

## From 32 ms to 3 ms in 0.x. Mostly by removing things.

This started as a bash script that took 32 ms to read one secret. We rewrote the reader in Rust, a language built for fast, safe programs, and in the public benchmark 0.x took 3 ms on an M5 Mac. 1.0.0 kept that read path and changed the math under it. 1.1.0 removed more work: it prepares the key once per run. AI agents did a lot of the building, and we kept notes like anthropologists, mistakes included.

1. **Stop spawning [`age`](https://github.com/FiloSottile/age)**, the tool the bash script started for every read. The binary decrypts the store itself, Secure Enclave keys included. Since 1.0.0 it also encrypts every write: no [`age`](https://github.com/FiloSottile/age) process, no plugin process, no shell.
2. **One decrypt per scope.** Five names cost what one name costs. In the 0.x benchmark on the M5 chip path, five secrets took 9.06 ms and one took 9.05 ms.
3. **A names-only index.** It records which scope holds which name, so a warm read decrypts one scope instead of all of them. No values, no keys.
4. **No PATH search.** The reader never runs a binary it finds on PATH. That closed a security hole (see [the story](https://fastsecrets.abediaz.ai/story/#lessons)).
5. **Native `run`.** The reader puts values in the program's environment and, without `--mask`, becomes the program itself, so no parent holding the values stays alive. With `--mask` it stays as a filter on the program's output.

**Same machine, same protocol (M5, software key, 0.x)**

|  | bash tool | fastsecrets 0.x |
| --- | --- | --- |
| read one secret | 32.07 ms | 3.24 ms |
| start a program with one secret | 45.44 ms | 4.70 ms |
| start a program with five secrets | 174.53 ms | 4.75 ms |

secrets-index numbers for 0.x. We did not measure each step's saving in isolation. The table shows where it started and where it ended.

**Research footnote:** Round 1 timed the bash read at 46 to 48 ms; under the final protocol, its software-key read measured 32.07 ms.

    [![The 0.x read paths, drawn from the secrets-index benchmark. Two read paths side by side. fastsecrets get is one native process (run takes the same path): process start, read key and scopes, the names-only index, decrypt in-process with no age binary, value out plus an access log line; 3.24 ms get1 median on the M5 with a software key, 9.05 ms with the Secure Enclave. The old bash reader starts bash, lists scopes, spawns age -d per scope, lets age decrypt the whole scope and finds the line with awk; 32.07 ms. Bars below compare get1 medians: software key fastsecrets 3.24, fnox 6.74, fnox daemon 7.93, sops 12.82, the old bash reader 32.07, pass 41.86; Secure Enclave fnox daemon with its cache 8.00, fastsecrets 9.05, fnox 17.90, sops 25.68.](https://fastsecrets.abediaz.ai/assets/diagrams/read-path-light-1200.webp)](https://fastsecrets.abediaz.ai/assets/diagrams/read-path-light@2x.webp)

Where the milliseconds went in 0.x.

**Research footnote:** The 0.34 ms in the diagram's top note is one sandbox trace on the M5, not a benchmark figure.

[Read the whole story: the timeline, the lessons and the agents' mistakes](https://fastsecrets.abediaz.ai/story/)

## Built for the hot path.

A voice agent has a person on the line, and every pause is one they hear. Three rules keep secrets out of that pause and out of the transcript.

- **Batch every name a step needs into one call.** One `run` with five names costs about what one costs. Five separate calls cost five process starts and, with a chip key, five chip operations that queue behind each other.
- **Use `run`, not `get`.** `run` hands values to the program and prints nothing. `get` prints, and printed values land in transcripts.
- **Read at start, not per turn.** Read the key once when the engine starts. Then a turn costs nothing.

```
fastsecrets run --mask ANTHROPIC_API_KEY OPENAI_API_KEY -- python voice_agent.py
```

### The Sparephone test, on 0.x

We wrapped a voice agent's start command in `run` and replayed 60 turns per condition.

- **About +3 ms at process start.**
- **0 ms per turn.** The key is read once, when the engine builds.
- **No value in argv, in files or in the replay output.**
- **One honest catch:** the key was visible in the child's environment to `ps` run by the same user. See the security model.
- **Then a real call.** We stored a real API token, wrapped the live agent in `run` and phoned it. The key was ready in 9.0 ms with a Secure Enclave key. The call ran 10 turns, and a scan of every log and transcript found 0 traces of the token.

**Research footnote:** Process start cost +3.2 ms median, about +4 ms with masking on. We sampled the process list about 140 times during two of the replay pairs and scanned every output file. The replay was simulated, on one Mac (echo brain, fake speech output, real Whisper speech-to-text), with a software key and reader version 0.3.1. It shows startup cost and transcript hygiene. It does not show a live model turn.

One call, three dummy keys, recorded with 0.x. `agent-step.sh` is a three-line stand-in for an agent step: it counts the keys it received and prints none.

**Slow reads, if you read on the chip every step:** in the 0.x benchmark on the M4 Air, some chip reads took much longer than the typical one. Reading once at start keeps that out of every turn.

**Research footnote:** On the M4 Air, 90% of chip reads finished within 14.25 ms against a median of 8.54 ms. fnox's chip read without its daemon shows the same jump, so it looks like the Air's Secure Enclave path; the cause was not investigated. On the M5 the jump is rare.

## What it stops. What it does not.

Your secrets live in [age](https://github.com/FiloSottile/age) files in a git repository you own, one file per scope, each encrypted with a post-quantum hybrid. Think of a safe with drawers: each of your machines has its own key, and it opens only the drawers you gave it. On a Mac that can hold one, that key never leaves the Secure Enclave chip.

### Protects against

- **A copied key file, in chip mode.** The key file is a handle only this Mac's chip can use. A backup, a synced folder or a stolen disk image of it decrypts nothing anywhere else.
- **A machine reading a scope it was not encrypted to,** even with the file in hand. The boundary is cryptography.
- **Accidental leaks into transcripts, shell history, `ps` output, logs and commits.** No value on a command line. `run` never prints. `--mask` replaces an accidental echo with `[secret:NAME]`. The access log records names only.
- **A planted [`age`](https://github.com/FiloSottile/age) or plugin on PATH.** fastsecrets runs none. The bash side reads and writes store files through the binary.
- **A store file of another kind.** A classic key's entry, an unknown entry type or a header over the limit is refused before any key is tried.
- **Silent corruption.** Every write proves its ciphertext decrypts back before replacing the old one.
- **An agent printing a run-only secret, or deleting by mistake.** Mark a secret with `set NAME --run-only` and a recognized agent shell can use it only through `run`, masked. `rm`, `purge`, `edit --reencrypt` and `rekey` refuse there and change nothing. Both are guardrails, never security boundaries.
- **A quiet edit of the access log after it was sealed and pushed.** Writes and the hourly sync push a seal of the log into the store, and `fastsecrets log verify` names any sealed line that changed. It cannot stop an edit to lines not sealed yet.

### Does not protect against

- **The Mac keychain cache, if you opt in.** It is off by default. With `FASTSECRETS_BACKEND=keychain` on a Mac, writes and every `load` or hourly sync copy values into the login keychain, for other programs that read it. Those copies are as safe as your login keychain, and the chip does not guard them. The native `get` and `run` never read it.
- **Same-user `ps` reading a child's environment.** `run` puts values in the program's environment. While that program runs, another process running as you can read that environment. We confirmed this on macOS.
- **Anything running as you.** A process in your account can run fastsecrets and use this machine's key. The Secure Enclave stops the key being copied. It does not stop it being used.
- **The program you hand a secret to.** It holds the value and can print or send it in any form. `--mask` matches exact values only; a base64 or URL-encoded copy gets through.
- **Software mode at rest.** The key file is the whole key. Disk encryption is your protection.
- **Revocation and metadata.** Deleting does not un-read a value; rotate at the source. Names are not encrypted; values are.
- **Whoever can push to your store's remote.** Keep it private.
- **Values that sat in a 0.x store.** They stay in that store's git history under the 0.x keys, classic ones by default. Replace the values that live long.
- **A release replaced at its source.** `install.sh` checks the download against a SHA-256 list from the same host, so it catches a broken download only.

`--mask` catches an accidental echo of an exact value. An encoded copy, such as base64, gets through. Recorded with 0.x.

   [![The architecture of fastsecrets 0.x. A coding agent and a voice agent call fastsecrets run --mask, the native Rust reader, which has no daemon and no plaintext cache. It reads ciphertext from the scope files in a git repo, decrypts in-process with this machine's key (a software key file, mode 600, or a Secure Enclave key that stays in the chip) and hands values to your command in its environment, nothing printed. The bash tools for set, edit and init encrypt with age and commit. Dashed lines: git push and pull to a private git remote, and load with an hourly sync to other machines, each with its own key. Each scope is encrypted only to the keys in recipients/<scope>.txt.](https://fastsecrets.abediaz.ai/assets/diagrams/architecture-light-1200.webp)](https://fastsecrets.abediaz.ai/assets/diagrams/architecture-light@2x.webp)

One store, many machines, one key per machine, as drawn for 0.x. Two things changed in 1.0.0: the write side runs no `age` (the binary encrypts every store file), and with a chip key a small helper stays running. Not drawn: the Mac keychain cache, which is opt-in and off by default.

## Why not the Keychain?

Every Mac has a Keychain. For an agent, it can stop and wait for a person to click "Allow". And it keeps the keychain unlocked in a daemon while you are logged in.

### What runs

`securityd` is a resident daemon that holds the keychain unlocked while you are logged in. fastsecrets decrypts from the store on every read: with a key file in the binary, with a chip key in the Secure Enclave. With a chip key, a process of fastsecrets stays running by default too: the chip helper, which holds only the key's handle, never a value.

secrets-index timed the Keychain against 0.x: [the keychain rows](https://fastsecrets.abediaz.ai/benchmark/#keychain), under 0.6.0.

### Prompts

The login keychain can raise an "allow access" or password dialog, and an agent has no one to click it. With no screen (an agent, SSH, a sandbox) the call can fail or hang (one of our own keychain tests hung for 8 minutes in a sandbox). fastsecrets makes its chip key with no Touch ID or passcode prompt, so a read never stops to ask.

**The trade-off**

|  | macOS Keychain | fastsecrets key file | fastsecrets chip key |
| --- | --- | --- | --- |
| Where the unlocking key lives | your login password; the keychain stays unlocked while you are logged in | a key file on disk | inside the Secure Enclave; it cannot be copied off |
| Other processes running as you | can read values while it is unlocked, once allowed (items saved with `-A` need no allow step) | can read the key file | can use the key, cannot take it away |
| Prompts or hangs | yes, with no screen | never | never (no Touch ID or passcode prompt on the key) |
| Linux | no | yes | no (Mac only) |
| Copies of each secret | a second copy to keep in sync | one encrypted store | one encrypted store |

Want a keychain copy anyway, for other programs? It is an opt-in: [see the docs](https://fastsecrets.abediaz.ai/docs/#keychain).

## 60 seconds, four commands.

Install with one of the three lines at the top, then:

```
fastsecrets init                                   # a new store and this machine's key
fastsecrets set OPENAI_API_KEY                     # prompts twice, hidden; or pipe it in
fastsecrets run OPENAI_API_KEY -- python app.py    # the program gets the key; fastsecrets prints nothing
                                                   # (add --mask in case the program does)
fastsecrets list                                   # names and scopes, never values
```

- `init` makes the store at `~/.fastsecrets/store` (a git repository) and a post-quantum key at `~/.fastsecrets/key.txt`. On a Mac with a Secure Enclave, macOS 26 or newer and the chip helper (a `cargo install` has none), the key lives in the chip; elsewhere it is a key file, and `init` says why.
- With a chip key, make the recovery key next: `fastsecrets recovery init`, in your own terminal.
- `set` never takes the value as an argument. Run it in your own terminal, never in an agent's chat.
- fastsecrets needs git. It runs no [age](https://github.com/FiloSottile/age) program, so neither age nor a plugin has to be installed. macOS 15 is the oldest system 1.0.0 was tested on; 1.1.0 was tested on macOS 27.3.
- More machines: add a private git remote and enroll each machine with its own key. A private key is never copied between machines.

[The full guide: scopes, machines, sync, recovery, troubleshooting](https://fastsecrets.abediaz.ai/docs/)

Recorded with 0.x in a throwaway home folder with a dummy value. The commands are the same in 1.x, which prints its own paths (`~/.fastsecrets`) and an `age1pq1...` key. `run` hands the value to the program; nothing prints it.

## Rules your agent can follow today.

Paste these into your agent's instructions, or link the ready-made skill.

`--mask` turns on by itself when the shell looks like an agent's (`CLAUDECODE`, `CODEX_THREAD_ID`, `GEMINI_CLI`, `CURSOR_AGENT` and others). Pass it anyway.

```
- Read secrets only with: fastsecrets run --mask NAME... -- COMMAND
- Never run a bare fastsecrets get. Its output is the value, and it lands in your transcript.
- One run per step, with every name the step needs.
- Never put a value on a command line, in a file, a commit, a log, a memory or a message.
- Never delete or re-encrypt (rm, purge, edit --reencrypt, rekey): pass the command to the user.
- Never turn the chip helper on or off (chip-helper on|off): that is for the user too.
- To store a value, tell the user to run: fastsecrets set NAME (in their own terminal).
- If a value shows up in a transcript or log, say so. The user rotates it at the provider.
```

### [SKILL.md](https://fastsecrets.abediaz.ai/agents/#skill)

A ready-made agent skill with these rules, error meanings and the exact steps for storing a new key. Install: `ln -sfn "$PWD/skill" ~/.claude/skills/fastsecrets`

### [AGENTS.md](https://fastsecrets.abediaz.ai/agents/#agentsmd)

Rules for coding agents that use fastsecrets or work on its code.

### [llms.txt](https://fastsecrets.abediaz.ai/llms.txt)

A short index for agents: install lines, the three commands, the rules, links.

## Don't trust us. Check it.

secrets-index is a public, peer-checkable benchmark of local secrets tools. It ships every timed attempt, so anyone can recompute every table and verdict with Python 3 and one command. It measured fastsecrets 0.x and has not been rerun on 1.x.

```
python3 verify.py            # 4 to 7 minutes on an Apple M5 Pro
python3 verify.py --quick    # about 10 s
```

`verify.py` recomputes every table and verdict from the published data and compares the result with the published output. It exits non-zero on any mismatch.

**Research footnote:** `verify.py` checks the sha256 of every data file, recomputes every table, runs two independent recomputes, reruns every verdict and diffs the result byte for byte against the published output.

The quick mode only: it skips the slowest checks. The full run takes minutes.

### How it is fair

- Each tool runs in its documented default mode, compared mode to mode.
- Each session runs hundreds of timed rounds, in a random order.
- A win has to be clear. A small or uncertain gap counts as a tie.
- No blended score. One table per operation per machine.
- **Conflict of interest, stated up front:** the benchmark's author wrote one entrant. It is tagged `[author]` everywhere. Some protocol changes came after data was seen, and each one is dated in PROTOCOL.md.

**Research footnote:** Each session is 20 warmup rounds and 300 timed rounds, in a seeded random order. A win needs a 95% interval that excludes zero and a gap above 0.5 ms and 5%. The protocol was frozen as v0.2 before the product changes were measured; v0.3 and v0.3.1 were amended after data was seen.

### What we report against ourselves

The fnox daemon row and its 7 wins over our 0.x chip mode.

**Rerun it on your machine:** RERUN.md has the exact commands, timing estimates and hardware notes for macOS and Linux. Known gaps are listed in GAPS.md.

**Add your tool:** open a ["Request a tool" issue](https://github.com/abe238/secrets-index/issues/new?template=request-a-tool.yml) on GitHub, or add it yourself (RERUN.md, "Adding a tool") and open a pull request.

**Research footnote:** Adding a tool takes a pinned install, a generator entry with its documented default mode and exact argv, 5 of 5 on validate, and a new session set.

[All results, per machine and mode](https://fastsecrets.abediaz.ai/benchmark/)

## Limits

- **No outside audit yet.** The post-quantum code passes the NIST and Wycheproof known answers and a cross-check against AWS-LC; see the [security model](https://github.com/abe238/fastsecrets/blob/main/README.md#security-model).
- **ML-KEM-768 with a 128-bit file key is below CNSA 2.0**, and none of it is FIPS validated.
- **The speed numbers come from one M5 Pro and one Linux cloud server.** The Linux numbers are key-file reads.
- **The public cross-tool benchmark measured 0.x.** secrets-index has not been rerun on 1.x.

## Questions

**I use 0.x. What changes?**

1.x uses a new store: it does not read a 0.x store, and no further 0.x releases are planned. Move your secrets once, by hand, with the [upgrade page](https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md). On 0.6.0, `fastsecrets update` installs the latest 1.x release, so read that page first.

**How does it compare with other tools?**

secrets-index compared fastsecrets 0.x with fnox, sops and others, and its results are on the [benchmark page](https://fastsecrets.abediaz.ai/benchmark/) under 0.6.0. It has not been rerun on 1.x. On one M5 Pro, 1.1.0 reads one name in 1.97 ms with a key file and 13.30 ms with a chip key (helper on, back to back).

**Why not cache decrypted secrets?**

A cache keeps every secret in plain text in a long-lived process. fastsecrets decrypts from the store on every read and keeps no value between calls. With a chip key, the helper that stays running holds the key's handle, never a value or a file key.

**What does "software mode" mean?**

A key file: the whole private key in a file, mode 600, plus a names-only index. Anyone who can read the key file can read every secret it is a recipient of. Linux uses one, and so do Macs without a Secure Enclave, Macs on macOS older than 26, installs without the chip helper, and `init --file`.

**Does it need a daemon or a background process?**

With a chip key, a small one, on by default: the chip helper stays running for your user while you use secrets, holds only the key's handle, and exits after 10 minutes without a read. `fastsecrets chip-helper off` turns it off. With a key file, `get` and `run` keep nothing resident. `sync install` runs an hourly `load` to keep machines current; that job serves no reads.

**Will it slow down my voice agent?**

Read every key once, when the engine starts. In our simulated test on 0.x, wrapping the agent's start command cost about 3 ms at startup and 0 ms per turn, because the key was read once.

**Can another program see the secret?**

The program you hand it to can. While it runs, another process running as you can read its environment with `ps`. No other plaintext copy is kept by default; a Mac login-keychain cache is opt-in with `FASTSECRETS_BACKEND=keychain`.

**Where do my secrets live?**

In [age](https://github.com/FiloSottile/age) files in a git repository you own, one file per scope, each encrypted with a post-quantum hybrid. They are standard age files: with the recovery key file and its passphrase, stock [`age`](https://github.com/FiloSottile/age) opens a scope without fastsecrets.

**What happens if I lose my Mac?**

A chip key does not survive a new logic board or a new Mac. That is what the recovery key is for: `fastsecrets recovery init` makes one extra post-quantum key, locked with a passphrase it makes for you. Keep the file and the passphrase in two different places.

**Can I add my tool to the benchmark?**

Yes. Open a ["Request a tool" issue](https://github.com/abe238/secrets-index/issues/new?template=request-a-tool.yml) on GitHub, or add it yourself (RERUN.md, "Adding a tool") and open a pull request.
