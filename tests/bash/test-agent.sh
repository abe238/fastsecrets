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
  { shasum "$SECRETS_DIR"/store/*.age "$SECRETS_DIR"/recipients/*.txt
    git -C "$SECRETS_DIR" rev-parse HEAD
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

for agent in SECRETS_AGENT=1 CLAUDECODE=1 CODEX_THREAD_ID=x; do
  A() { env "$agent" "$FS" "$@"; }
  refused "$agent rm" A rm ALPHA
  refused "$agent rm --yes" A rm ALPHA --yes
  refused "$agent rm --scope" A rm GAMMA --scope mac --yes
  refused "$agent login rm" A login rm site.example --yes
  refused "$agent purge" A purge
  refused "$agent purge --scope" A purge --scope all
  refused "$agent edit --reencrypt" A edit --reencrypt all
done

err="$(SECRETS_AGENT=1 "$FS" rm ALPHA --yes 2>&1)"
eq "the line names the command to run" "$err" \
  "fastsecrets rm: refused in an AI agent's shell; ask the person to run 'fastsecrets rm ALPHA' in their own terminal"
has "and keeps the scope that was given" "$(SECRETS_AGENT=1 "$FS" login rm site.example --scope mac 2>&1)" \
  "'fastsecrets login rm site.example --scope mac'"
# The internal path set, rm and purge share: edit with the apply helper as its editor.
refused "rm through edit's helper" env SECRETS_AGENT=1 _SECRETS_OP=rm _SECRETS_NAME=ALPHA \
  EDITOR="$BIN/_fastsecrets-apply" "$FS" edit all
refused "login rm through edit's helper" env SECRETS_AGENT=1 _SECRETS_OP=login-rm _SECRETS_NAME=site.example \
  _SECRETS_KIND=logins EDITOR="$BIN/_fastsecrets-apply" "$FS" edit mac
refused "purge through edit's helper" env SECRETS_AGENT=1 _SECRETS_OP=purge \
  EDITOR="$BIN/_fastsecrets-apply" "$FS" edit all

# Help and usage errors are as before.
rc "rm --help still works for an agent" 0 env SECRETS_AGENT=1 "$FS" rm --help
rc "a bad rm is still a usage error" 2 env SECRETS_AGENT=1 "$FS" rm 'bad-name'
rc "purge with an unknown option is still a usage error" 2 env SECRETS_AGENT=1 "$FS" purge --force
rc "login rm with no name is still a usage error" 2 env SECRETS_AGENT=1 "$FS" login rm

# Agents still create and replace.
yes "set works for an agent" bash -c "printf 'agent-made' | SECRETS_AGENT=1 '$FS' set MADE --scope mac"
eq "and landed" "$(S get MADE)" "agent-made"
yes "replacing works for an agent" bash -c "printf 'agent-new' | SECRETS_AGENT=1 '$FS' set MADE --scope mac"
eq "and landed too" "$(S get MADE)" "agent-new"
yes "login set works for an agent" bash -c "printf 'pw-2' | SECRETS_AGENT=1 '$FS' login set site.example"
eq "and landed as well" "$(S login get site.example)" "pw-2"

# A person's shell (no agent variable, or an empty one) is unaffected.
yes "a person can rm" env SECRETS_AGENT= "$FS" rm MADE --yes
no "and it is gone" S get MADE
yes "a person can login rm" S login rm site.example --yes
yes "a person can purge" S purge
hasnt "and the expired secret is gone" "$(plain all)" "OLD="
# Removing a machine: drop its key and re-encrypt. Refused for an agent, the server still
# reads the scope; done by a person, it no longer does.
grep -v -F "$SERVER" "$SECRETS_DIR/recipients/all.txt" >"$T/r" && cp "$T/r" "$SECRETS_DIR/recipients/all.txt"
no "an agent's re-encrypt" env SECRETS_AGENT=1 "$FS" edit --reencrypt all
yes "left the removed machine able to read" age -d -i "$T/server.key" "$SECRETS_DIR/store/all.env.age"
yes "a person can re-encrypt" S edit --reencrypt all
no "and the removed machine is cut off" age -d -i "$T/server.key" "$SECRETS_DIR/store/all.env.age"
finish
