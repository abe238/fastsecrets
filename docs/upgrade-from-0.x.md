# Upgrading from fastsecrets 0.x to 1.0.0

1.0.0 is a fresh start: it does not read a 0.x store, and no further 0.x releases are planned.

1.0.0 writes and reads only post-quantum store files, and it does not read a 0.x store,
whose files were encrypted to classic keys unless every key on a scope's list was a
post-quantum key file. Nothing converts it for you. You move your secrets once,
by hand: copy each scope's text out with 0.6.0, then paste it into a new 1.0.0 store. 1.0.0
never reads, changes or deletes the 0.x store.

While this machine has no 1.0.0 store and a `~/.config/fastsecrets` folder exists, 1.0.0
prints one line that points here.

**What was tested.** `tests/upgrade-page.sh` runs the commands on this page, as printed,
against a 0.6.0 test store with a key file and two scopes, then checks that every name
arrived with the same value. A 0.x store with a Secure Enclave key was not tested. The steps
are the same, and 0.6.0 then also needs `age-plugin-se`. The new store in the test used a key
file: moving into a store with a Secure Enclave key was not run. The test store had no git
remote, so 0.6.0's pull and push check did not run. The advice outside the command blocks
was not run either: the editor and clipboard steps, the look at the last value in step 5,
and a move from a second machine.

## Before you start

- Work on a machine that reads the 0.x store and can push to its remote, in your own
  terminal. 0.6.0's `edit` pulls the store first, then stops on a machine that cannot push,
  even when you change nothing. `edit` refuses without a terminal and in an AI agent's shell,
  in 0.6.0 and in 1.0.0.
- Use an editor in which you can select all of a scope's text: nano (`export EDITOR=nano`),
  or a GUI editor that waits until you close the file, such as `export EDITOR="code --wait"`.
  In a terminal editor, check that the whole text is selected, not only the part on the
  screen. Both versions open `$EDITOR`, and `vi` when it is unset.
- Your secrets pass through the clipboard in step 4. First turn off clipboard history (a
  clipboard manager, or one built into the system) and Handoff, which shares the clipboard
  with your other Apple devices (Universal Clipboard).
- 0.6.0 needs `age` 1.3 or newer on PATH, as it always did, and `age-plugin-se` for a 0.x
  Secure Enclave key. 1.0.0 needs neither.
- If your 0.x store is not at `~/.config/fastsecrets`, or its key is not at
  `~/.config/age/key.txt`, set `SECRETS_DIR` and `AGE_KEY` as you did for 0.x, and use your
  store's path in step 1.
- Keep the 0.x store until you have checked everything. Nothing on this page writes to it;
  0.6.0's `edit` only pulls it.

## 1. Write down the scope names

<!-- t10:scopes -->
```bash
ls ~/.config/fastsecrets/recipients/
```

Each `NAME.txt` there is a scope. Give each one a 1.0.0 name: lowercase letters, digits, `_`
and `-` only, not starting with `-`, and not a Windows device name (`con`, `nul` and the
like). A scope with capitals, such as `Prod`, gets a new name, such as `prod`. Keep a scope
named `mac` as `mac`: website logins go to `mac` by default when the store has one, else to
`all` while only this machine reads `all`, as in 0.6.0.

## 2. Install 0.6.0 into a side folder

<!-- t10:install -->
```bash
curl -fsSL https://raw.githubusercontent.com/abe238/fastsecrets/main/install.sh | sh -s -- --prefix ~/fastsecrets-0.6.0 --version v0.6.0
```

This puts a copy of 0.6.0 in `~/fastsecrets-0.6.0`, apart from your 1.0.0 install. Run it by
its full path, `~/fastsecrets-0.6.0/bin/fastsecrets`. Do not run `fastsecrets update` from it:
it would replace the side copy with the latest release, 1.0.0.

## 3. Make the 1.0.0 store

<!-- t10:init -->
```bash
fastsecrets init
```

This makes `~/.fastsecrets/store`, a new key for this machine, and the `all` scope. On a Mac
that can hold one, the key is in the Secure Enclave. Make the recovery key in step 7.

## 4. Move each scope

Do this once per scope, `all` first. Before each round, set two shell variables in your
terminal: `old`, the 0.x name, and `new`, the 1.0.0 name. For example `old=all new=all`, then
`old=Prod new=prod`.

A 0.x scope this machine cannot read is moved from a machine that can, once that machine is
enrolled in the new store (step 6). Install the 0.6.0 side copy there too (step 2), and do
this step on that machine. The scope's new list must then name only the machines that read
it in 0.x (below).

Copy the old scope's secrets. Your editor opens with the scope's text. Copy all of it, then
quit without saving: 0.6.0 says `no changes` and writes nothing.

<!-- t10:copy-env -->
```bash
~/fastsecrets-0.6.0/bin/fastsecrets edit "$old"
```

Make the new scope's recipients file, unless it is there already (`init` makes only `all`).
It starts as a copy of `all.txt`, which names every machine enrolled so far: on the first
machine, before step 6, only this machine's new key. Before the paste, open
`recipients/$new.txt`, new or already there, and keep only this machine and the machines that
read this scope in 0.x. Every machine on the list when you paste can read the scope, and that
first version stays in git history even after a machine is taken off the list.

<!-- t10:recipients -->
```bash
r="${FASTSECRETS_DIR:-$HOME/.fastsecrets/store}/recipients"
[ -e "$r/$new.txt" ] || cp "$r/all.txt" "$r/$new.txt"
```

Paste. Your editor opens with a short template. Replace all of it with what you copied, then
save and quit. 1.0.0 checks every line, encrypts the scope with post-quantum keys, checks
that it decrypts back, and commits. Then clear the clipboard: `pbcopy </dev/null` on a Mac.

<!-- t10:paste-env -->
```bash
fastsecrets edit "$new"
```

Then the same for the scope's website logins, and clear the clipboard after that paste too:

<!-- t10:copy-logins -->
```bash
~/fastsecrets-0.6.0/bin/fastsecrets edit --logins "$old"
```

<!-- t10:paste-logins -->
```bash
fastsecrets edit --logins "$new"
```

If the old side shows only comment lines (a scope with no secrets, or no logins), there is
nothing to move: skip that paste.

The text carries everything with it: run-only marks (`#@runonly NAME`) and time limits
(`#@expires NAME TIME`) are lines in it. The rules for secret names are the same as in 0.x,
and a name still lives in one scope only.

## 5. Compare the old and the new side

The same names should show, with the same RUN_ONLY and EXPIRES columns, under the scope
names you chose.

<!-- t10:list-old -->
```bash
~/fastsecrets-0.6.0/bin/fastsecrets list
```

<!-- t10:list-new -->
```bash
fastsecrets list
```

<!-- t10:logins-old -->
```bash
~/fastsecrets-0.6.0/bin/fastsecrets login list
```

<!-- t10:logins-new -->
```bash
fastsecrets login list
```

Then use one secret the way your programs do, for example
`fastsecrets run NAME -- your-command`.

These lists compare names only. A copy that stopped short loses the end of the text first, so
for each scope also open the new side with `fastsecrets edit "$new"` and
`fastsecrets edit --logins "$new"`, check that the last value arrived whole, and quit without
saving.

## 6. Other machines

Each machine needs a 1.0.0 key of its own: 0.x keys were classic keys by default, and 1.0.0
refuses classic keys. The old recipients lists are not copied: they name the old keys.

1. Give the new store a new private git repository as its remote. Its history has nothing in
   common with the 0.x store's.
2. Enroll each machine as the README's [Machines](https://github.com/abe238/fastsecrets#machines)
   section says under "Enrolling a new machine": it makes its key first, then clones the new
   store.
3. On this machine, add each new key to the lists of the scopes that machine should read,
   then run `fastsecrets edit --reencrypt <scope>` for each of those scopes.

## 7. The recovery key

<!-- t10-skip: it shows a passphrase that a person saves and then types back -->
```bash
fastsecrets recovery init
```

A Secure Enclave key cannot be copied or backed up, so make the recovery key. Keep the file
and the passphrase in two different places. The README has the details under
[Machines](https://github.com/abe238/fastsecrets#machines).

## 8. The hourly sync job

<!-- t10-skip: it installs a LaunchAgent or a cron line for the real user -->
```bash
fastsecrets sync install
```

This replaces the 0.x hourly job (0.5.0 and 0.6.0 write the same one). Until you run it, the old job depends on how 0.x was
installed:

- **Install script or `cargo install`:** installing 1.0.0 leaves the 0.x scripts in place.
  The 0.x job keeps running them against the 0.x store every hour, and never syncs the
  1.0.0 store.
- **Homebrew:** the upgrade removes the 0.x scripts. 1.0.0's formula puts a small stand-in
  at the path the job runs. It does nothing while there is no 1.0.0 store, and after that it
  runs 1.0.0's `fastsecrets sync run`.
- `fastsecrets sync status` and `fastsecrets verify` name the 0.x job
  (`a 0.x job is installed; run: fastsecrets sync install`) until you run `sync install`.

## 9. What stays behind

- **The 0.x store.** 1.0.0 never reads it. Its files, its git history and its remote still
  hold your values under the 0.x keys, classic ones by default. Replace values that live long at their provider.
  Delete the folder when you no longer need it.
- **Keychain items.** If 0.x ran with `SECRETS_BACKEND=keychain`, its copies stay in the login
  keychain under the secrets' own names. 1.0.0 never removes them. Delete them in Keychain
  Access when you no longer need them.
- **The side copy of 0.6.0.** Remove it when you are done:

<!-- t10:remove-side -->
```bash
rm -rf ~/fastsecrets-0.6.0
```
