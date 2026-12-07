#!/bin/bash
# In an AI agent's shell, the commands that destroy secrets or cut a machine off (rm,
# login rm, purge, edit --reencrypt) refuse with exit 1 and one line, and change nothing.
# set and login set still work there. A person's shell is unaffected.
. "$(dirname "$0")/lib.sh"
mk_store

printf 'login-pw' | S login set site.example >/dev/null 2>&1
printf 'p' | S set OLD --scope all --ttl 1s >/dev/null 2>&1
sleep 2

# Everything a destructive command could change: ciphertext, recipients, commits, log.
snap() {
  { shasum "$FASTSECRETS_DIR"/store/*.age "$FASTSECRETS_DIR"/recipients/*.txt
    git -C "$FASTSECRETS_DIR" rev-parse HEAD
    git -C "$T/origin.git" rev-parse main
    cat "$T/state/access.log" 2>/dev/null; } | shasum
}

# refused DESC CMD...: exit 1, nothing on stdout, exactly one line on stderr that sends
# the agent to the person, and nothing changed.
refused() {
  local d="$1" before out err r; shift
  before="$(snap)"
  out="$("$@" 2>"$T/err")"; r=$?; err="$(cat "$T/err")"
  eq "$d: exit 1" "$r" "1"
  eq "$d: nothing on stdout" "$out" ""
  eq "$d: one line on stderr" "$(printf '%s\n' "$err" | wc -l | tr -d ' ')" "1"
  has "$d: asks for the person" "$err" "in their own terminal"
  eq "$d: nothing changed" "$(snap)" "$before"
}

for agent in FASTSECRETS_AGENT=1 CLAUDECODE=1 CODEX_THREAD_ID=x; do
  A() { env "$agent" "$FS" "$@"; }
  refused "$agent rm" A rm ALPHA
  refused "$agent rm --yes" A rm ALPHA --yes
  refused "$agent rm --scope" A rm GAMMA --scope mac --yes
  refused "$agent login rm" A login rm site.example --yes
  refused "$agent purge" A purge
  refused "$agent purge --scope" A purge --scope all
  refused "$agent edit --reencrypt" A edit --reencrypt all
done

err="$(FASTSECRETS_AGENT=1 "$FS" rm ALPHA --yes 2>&1)"
eq "the line names the command to run" "$err" \
  "fastsecrets rm: refused in an AI agent's shell; ask the person to run 'fastsecrets rm ALPHA' in their own terminal"
has "and keeps the scope that was given" "$(FASTSECRETS_AGENT=1 "$FS" login rm site.example --scope mac 2>&1)" \
  "'fastsecrets login rm site.example --scope mac'"
# Each command refuses up front, so the line is its own and not edit's (which always
# names a scope), with or without anything to purge.
eq "login rm without a scope" "$(FASTSECRETS_AGENT=1 "$FS" login rm site.example 2>&1)" \
  "fastsecrets login rm: refused in an AI agent's shell; ask the person to run 'fastsecrets login rm site.example' in their own terminal"
eq "purge without a scope" "$(FASTSECRETS_AGENT=1 "$FS" purge 2>&1)" \
  "fastsecrets purge: refused in an AI agent's shell; ask the person to run 'fastsecrets purge' in their own terminal"
# The internal path set, rm and purge share: edit with the apply helper as its editor.
refused "rm through edit's helper" env FASTSECRETS_AGENT=1 _FASTSECRETS_OP=rm _FASTSECRETS_NAME=ALPHA \
  EDITOR="$BIN/_fastsecrets-apply" "$FS" edit all
refused "login rm through edit's helper" env FASTSECRETS_AGENT=1 _FASTSECRETS_OP=login-rm _FASTSECRETS_NAME=site.example \
  _FASTSECRETS_KIND=logins EDITOR="$BIN/_fastsecrets-apply" "$FS" edit mac
refused "purge through edit's helper" env FASTSECRETS_AGENT=1 _FASTSECRETS_OP=purge \
  EDITOR="$BIN/_fastsecrets-apply" "$FS" edit all

# Help and usage errors are as before.
rc "rm --help still works for an agent" 0 env FASTSECRETS_AGENT=1 "$FS" rm --help
rc "a bad rm is still a usage error" 2 env FASTSECRETS_AGENT=1 "$FS" rm 'bad-name'
rc "purge with an unknown option is still a usage error" 2 env FASTSECRETS_AGENT=1 "$FS" purge --force
rc "login rm with no name is still a usage error" 2 env FASTSECRETS_AGENT=1 "$FS" login rm

# Agents still create and replace.
yes "set works for an agent" bash -c "printf 'agent-made' | FASTSECRETS_AGENT=1 '$FS' set MADE --scope mac"
eq "and landed" "$(S get MADE)" "agent-made"
yes "replacing works for an agent" bash -c "printf 'agent-new' | FASTSECRETS_AGENT=1 '$FS' set MADE --scope mac"
eq "and landed too" "$(S get MADE)" "agent-new"
yes "login set works for an agent" bash -c "printf 'pw-2' | FASTSECRETS_AGENT=1 '$FS' login set site.example"
eq "and landed as well" "$(S login get site.example)" "pw-2"

# An agent's write drops nothing, not even an expired secret: that would be a purge.
yes "an agent's set beside an expired secret" bash -c "printf 'x' | FASTSECRETS_AGENT=1 '$FS' set FRESH --scope all"
has "leaves the expired secret in the store" "$(plain all)" "OLD="
has "and its time limit line" "$(plain all)" "#@expires OLD "
has "and purge's help says so" "$("$FS" purge --help 2>&1)" "A write in an AI agent's shell leaves them in place."

# A person's shell (no agent variable, or an empty one) is unaffected.
yes "a person can rm" env FASTSECRETS_AGENT= "$FS" rm MADE --yes
no "and it is gone" S get MADE
yes "a person can login rm" S login rm site.example --yes
yes "a person can purge" S purge
hasnt "and the expired secret is gone" "$(plain all)" "OLD="
# Removing a machine: drop its key and re-encrypt. Refused for an agent, the server still
# reads the scope; done by a person, it no longer does.
printf 'pw' | S login set y.example --scope all >/dev/null 2>&1
grep -v -F "$SERVER" "$FASTSECRETS_DIR/recipients/all.txt" >"$T/r" && cp "$T/r" "$FASTSECRETS_DIR/recipients/all.txt"
no "an agent's re-encrypt" env FASTSECRETS_AGENT=1 "$FS" edit --reencrypt all
yes "left the removed machine able to read" age -d -i "$T/server.key" "$FASTSECRETS_DIR/store/all.env.age"
# set and login set encrypt to the current list too, so while a machine is missing from
# it that the store still carries, they refuse as well: edited only, then committed.
refused "set with a dropped machine" bash -c "printf 'v' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
refused "login set with a dropped machine" bash -c "printf 'v' | FASTSECRETS_AGENT=1 '$FS' login set x.example --scope all"
eq "the line names the re-encrypt" "$(printf 'v' | FASTSECRETS_AGENT=1 "$FS" set ANY --scope all 2>&1)" \
  "fastsecrets set: refused in an AI agent's shell; a machine was removed from recipients/all.txt and this write would cut it off; ask the person to run 'fastsecrets edit --reencrypt all' in their own terminal"
git -C "$FASTSECRETS_DIR" commit -qm "drop server" -- recipients/all.txt
git -C "$FASTSECRETS_DIR" push -q 2>/dev/null
refused "set after the list was committed" bash -c "printf 'v' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
yes "and the removed machine still reads" age -d -i "$T/server.key" "$FASTSECRETS_DIR/store/all.env.age"
yes "a person can re-encrypt" S edit --reencrypt all
no "and the removed machine is cut off" age -d -i "$T/server.key" "$FASTSECRETS_DIR/store/all.env.age"
yes "once the store carries the list, an agent's set works again" \
  bash -c "printf 'v' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
# Adding a machine cuts nobody off: an agent's set still works mid-enrollment.
age-keygen -o "$T/other.key" 2>/dev/null
OTHER="$(age-keygen -y "$T/other.key")"
printf '%s\n' "$OTHER" >>"$FASTSECRETS_DIR/recipients/all.txt"
yes "an agent's set with an added machine" bash -c "printf 'v2' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
yes "and the added machine reads it" age -d -i "$T/other.key" "$FASTSECRETS_DIR/store/all.env.age"
# A one-for-one swap keeps the key count, committed in the same second or not.
# A blank line in the list is not a key and matches none.
{ sed "s|$OTHER|$SERVER|" "$FASTSECRETS_DIR/recipients/all.txt"; echo; } >"$T/r" && cp "$T/r" "$FASTSECRETS_DIR/recipients/all.txt"
git -C "$FASTSECRETS_DIR" commit -qm "swap a machine" -- recipients/all.txt
refused "set after a committed swap" bash -c "printf 'v' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
git -C "$FASTSECRETS_DIR" reset -q --hard HEAD~1
# A removal made on another machine arrives with the pull and counts too.
git clone -q "$T/origin.git" "$T/elsewhere" 2>/dev/null
grep -v -F "$OTHER" "$T/elsewhere/recipients/all.txt" >"$T/r" && cp "$T/r" "$T/elsewhere/recipients/all.txt"
git -C "$T/elsewhere" commit -qm "drop other" -- recipients/all.txt
git -C "$T/elsewhere" push -q 2>/dev/null
before="$(shasum "$FASTSECRETS_DIR/store/all.env.age")"
out="$(printf 'v' | FASTSECRETS_AGENT=1 "$FS" set ANY --scope all 2>&1)"; r=$?
eq "set after a removal pushed from elsewhere: exit 1" "$r" "1"
has "and says why" "$out" "a machine was removed from recipients/all.txt"
eq "and the ciphertext is as it was" "$(shasum "$FASTSECRETS_DIR/store/all.env.age")" "$before"
yes "and the removed machine still reads" age -d -i "$T/other.key" "$FASTSECRETS_DIR/store/all.env.age"
# A store that is not a git checkout has only the key count to go on.
# The pull above left only this machine in the list; the store is still encrypted to
# this machine and the other one.
mv "$FASTSECRETS_DIR/.git" "$T/store.git"
eq "the list after the pull" "$(grep -cE '^age1' "$FASTSECRETS_DIR/recipients/all.txt")" "1"
refused "set in a store outside git, with a dropped machine" bash -c "printf 'v' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
# A git checkout with no commits yet has nothing to compare: the count still refuses, and
# with the store's own list back a set goes through.
git -C "$FASTSECRETS_DIR" init -q
rc "set in a store with no commits, with a dropped machine" 1 bash -c "printf 'v' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
printf '%s\n' "$OTHER" >>"$FASTSECRETS_DIR/recipients/all.txt"
yes "set in a store with no commits, full list" bash -c "printf 'v3' | FASTSECRETS_AGENT=1 '$FS' set ANY --scope all"
yes "and the other machine still reads" age -d -i "$T/other.key" "$FASTSECRETS_DIR/store/all.env.age"
rm -rf "$FASTSECRETS_DIR/.git"
mv "$T/store.git" "$FASTSECRETS_DIR/.git"
finish
