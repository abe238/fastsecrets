---
name: fastsecrets
description: Use whenever a task needs an API key, token, password or website login, whenever a credential must be stored or read, or whenever you are about to tell the user how to save a key. Exact commands for the post-quantum encrypted fastsecrets store and the rules that keep values out of chat, transcripts, command lines and logs.
---

# Using secrets with fastsecrets

`fastsecrets` keeps secrets in a git store (default `~/.fastsecrets/store`) of post-quantum
[age](https://github.com/FiloSottile/age) files (age is a small, widely used open-source file
encryption format).
`fastsecrets help` lists every command; `fastsecrets help run` explains one.

You use credentials. You never see them.

## Using a secret

- Find the name: `fastsecrets list` (names and scopes, never values).
  Website logins: `fastsecrets login list`.
- Use it: `fastsecrets run --mask NAME -- COMMAND`. The value goes into the command's
  environment as `$NAME`. It is never printed and never on a command line.
  - Different variable name: `fastsecrets run --mask GH_TOKEN=GITHUB_TOKEN -- gh api user`
  - Website login: `fastsecrets run --mask P=login:example.com U=login:example.com:username -- ./script`
  - Several at once: `fastsecrets run --mask A B C -- COMMAND`
- **Prefer a committed env file when the repository has one.** It lists the secrets a
  command needs as `VAR=fastsecrets://NAME` lines and holds no values:
  `fastsecrets run --mask --env-file .fastsecrets -- npm test`. Look for it in the README
  or the repository root before you pick names yourself. Extra SPECs on the command line
  win over the file. Read the file first: it decides which secrets the command receives.
  If you write one, put only `VAR=fastsecrets://NAME` lines and `#` comments in it, never a
  value (a value is refused anyway, without being echoed). Website logins stay on the
  command line (`P=login:SITE`); the file does not accept them.
- **Prefer `run` over `get`.** `run` hands values to the command; `get` prints them, and
  whatever is printed can land in your transcript.
- **Batch the names a step needs into one call.** One `run` with five names costs about
  what one name costs (one decrypt per scope file). Five separate calls cost five process
  starts and, with a Secure Enclave key, five chip operations that queue behind each
  other. For a voice agent or any hot path: one `fastsecrets run` per step, every name in it.
  A website login spec (`VAR=login:SITE`) moves the whole call off the fast native path to
  the slower helper scripts, so keep login specs out of a hot path.
- Always pass `--mask`. It replaces any secret the command prints with `[secret:NAME]`
  before the output reaches you. (It turns on by itself when the shell sets a known agent
  variable such as `CLAUDECODE` or `CODEX_THREAD_ID`, or `FASTSECRETS_AGENT=1`, but do not rely
  on being recognized: that is an environment check, a guardrail and never a security
  boundary.) If you see that marker, the command echoed a secret: do not try to
  get around it. Use `--no-mask` only when the command is meant to write the value
  somewhere (rendering a config file to disk), and never when its output comes back to you.
- The filter matches exact values only. Do not run a command whose purpose is to print,
  encode or transform the secret (`env`, `printenv`, `base64`, `curl -v`).
- Inside a script, `"$(fastsecrets get NAME)"` assigned to a variable is fine, and
  `fastsecrets get A B` prints `NAME=value` lines, all or nothing. Never run a bare
  `fastsecrets get NAME` or `fastsecrets login get NAME` yourself: its output is the value,
  and it lands in your transcript.
- **Run-only secrets.** A secret the user stored with `--run-only` is for `run` alone. In a
  recognized agent shell `get` (also `get A B`, all or nothing), `get --copy` and
  `load --render` refuse it with exit 1 and a line saying it is run-only, and
  `run --no-mask` refuses it. Use `fastsecrets run --mask NAME -- COMMAND`.
  Do not get around it. You may set a new value (the mark stays) or add the mark with
  `fastsecrets set NAME --run-only`; removing it (`--no-run-only`) is for the user.

## Never

- Never print, echo, log or write a value. Never pass one as an argument. Never put one
  in a commit, a memory file, a chat message, an issue, or any external service.
- Never read `store/*.age` with `age` directly, the machine key (`~/.fastsecrets/key.txt`),
  or the macOS keychain with `security`. Go through `fastsecrets run`.
- Never run `fastsecrets export`, `fastsecrets recovery` or `fastsecrets edit` (it opens
  every value in an editor). They are for the user at their own terminal, and `export`,
  `recovery init` and `edit` refuse a recognized agent's shell anyway.
- Never run `fastsecrets chip-helper on` or `fastsecrets chip-helper off`. Fast chip reads
  (a helper that stays running for the user, on by default with a chip key) are turned off
  or back on by the user at their own terminal, and both refuse in a recognized agent
  shell. `fastsecrets chip-helper status` is fine: it writes, removes and starts nothing.
  A chip read by `get` or `run` starts that helper; it exits after 10 minutes without a
  read.
- Never delete or re-encrypt. `fastsecrets rm`, `fastsecrets login rm`, `fastsecrets purge`,
  `fastsecrets edit --reencrypt` and `fastsecrets rekey` (re-encrypting is how a machine is cut
  off) are for the user. In a recognized
  agent shell they refuse with exit 1 and one line, `refused in an AI agent's shell; ask the
  person to run '...' in their own terminal`, and change nothing: give the user that command.
  Do not get around it (unsetting variables, editing the store, overwriting with `set`). The
  check reads environment variables, so it is a guardrail and never a security boundary: if a
  delete does not refuse, still leave it to the user. Creating or replacing a value with
  `fastsecrets set` is allowed, except after a machine was removed from `recipients/` and
  before the user re-encrypts: then `set` refuses the same way, naming
  `fastsecrets edit --reencrypt` for the user to run. Your `set` leaves expired secrets in
  place; dropping them is `purge`, for the user.
- Never use `set -x` or `bash -x` around a command that holds a secret.

## Storing a new secret

The common way a key leaks is a command shape that puts the value on the command line,
where it lands in the transcript and in shell history.

1. **Never give a command shape where the value goes on the command line.** No
   `NAME=value`, no `fastsecrets set NAME value`, no `echo key | ...` typed into a chat.
2. **Use `fastsecrets set NAME`.** It prompts twice with hidden input and never takes the
   value as an argument. `--scope S` picks the scope (default `all`).
3. **The user does it in their own terminal window**, not through an agent's shell
   passthrough: `fastsecrets set` shows its hidden prompt only when stdin is a terminal.
   Give this instruction verbatim:
   - Open a terminal.
   - Type: `fastsecrets set EXAMPLE_API_KEY` and press Return.
   - Paste the key at "Value for EXAMPLE_API_KEY:" (nothing shows), Return, paste again at
     "Again:", Return.
   - Check: `fastsecrets list` shows the NAME (never the value).
4. **A short-lived credential:** `fastsecrets set NAME --ttl 2h` stops being served after
   the limit on every machine.
   **A secret an agent should use and never see:** `fastsecrets set NAME --run-only`.
5. **A website login:** `fastsecrets login set example.com --user NAME` in the user's
   terminal. It prompts for the password.
6. **If a value ever appears in chat or a log:** tell the user plainly, have them revoke or
   rotate it at the provider first, then store the NEW one with rule 3. Do not repeat the
   value back. Do not write it to any file or memory.

## When something fails

| Message | Meaning | Do |
|---|---|---|
| `not found` | no secret of that name on this machine | check `fastsecrets list`; ask the user to store it |
| `expired at ...` | it was stored with a time limit | ask the user to set it again if still needed |
| `is run-only` | the user marked it for `run` alone | use `fastsecrets run --mask NAME -- COMMAND`; never ask the user to remove the mark for you to read it |
| `more than one readable scope` | the name exists twice | tell the user; they remove one with `fastsecrets rm NAME --scope S` |
| `refused in an AI agent's shell` | a delete, a re-encrypt or `chip-helper on`/`off` is for the user | give the user the quoted command to run in their own terminal |
| `cannot push to the store's remote` | this machine has read-only access | make the change on a machine that can push |
| `decrypts none of the scope(s)` | this machine's key is not a recipient | tell the user; see "Enrolling a new machine" in the README |
| `helper scripts, which are not installed` | a `cargo install` without the bash side | the user runs `fastsecrets setup-libexec` |
| `no age identity` | no key on this machine yet | first machine: the user runs `fastsecrets init`; a machine joining an existing store: "Enrolling a new machine" in the README, not `init` |

`fastsecrets verify` checks that this machine's copy is sound and current. Run it when a
secret looks stale or missing, and report its `problem:` lines to the user rather than
fixing them by editing the store yourself.

Other commands: `fastsecrets load` (pull and refresh this machine),
`fastsecrets update` (upgrade fastsecrets itself to the latest release),
`fastsecrets sync status`, `fastsecrets log [NAME]` (who read what, names only),
`fastsecrets log verify` (has the access log changed since it was sealed?). Never edit the
access log or `audit-seals/`. For the user only: `fastsecrets rm NAME`,
`fastsecrets login rm NAME`, `fastsecrets purge`, `fastsecrets rekey`, `fastsecrets log seal --restart`.
