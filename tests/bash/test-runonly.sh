#!/bin/bash
# Run-only secrets: in an AI agent's shell every path that prints or copies the value
# refuses (exit 1, nothing on stdout), and run hands it to a masked command. A person's
# shell is unaffected. Agents can add the mark and keep it, never clear it.
. "$(dirname "$0")/lib.sh"
mk_store
A() { FASTSECRETS_AGENT=1 "$FS" "$@"; }

yes "a person sets a run-only secret" bash -c "printf 'ro-value-123' | '$FS' set ROKEY --scope mac --run-only"
has "the scope carries the mark" "$(plain mac)" "#@runonly ROKEY"
eq "a person still reads it" "$(S get ROKEY)" "ro-value-123"
has "list shows the column" "$(S list)" "RUN_ONLY"
has "and marks it" "$(S list | grep ROKEY)" "yes"
has "and the others as no" "$(S list | grep ALPHA)" "no"

# Every value path in an agent's shell: exit 1, nothing on stdout, one line naming run.
for agent in FASTSECRETS_AGENT=1 CLAUDECODE=1 CODEX_THREAD_ID=x; do
  out="$(env "$agent" "$FS" get ROKEY 2>"$T/err")"; r=$?
  eq "$agent get: exit 1" "$r" "1"
  eq "$agent get: nothing on stdout" "$out" ""
  has "$agent get: points at run" "$(cat "$T/err")" "use 'fastsecrets run ROKEY -- COMMAND'"
done
out="$(A get ROKEY --copy 2>&1)"; r=$?
eq "get --copy: exit 1" "$r" "1"
has "get --copy: refused as run-only, before the clipboard" "$out" "is run-only"
# A masked run's own read is the one exception; it never covers --copy.
# The clipboard stub fails too, so the exit code alone proves nothing: check the reason.
out="$(env FASTSECRETS_AGENT=1 _FASTSECRETS_RUN_MASKED=1 "$FS" get ROKEY --copy 2>&1)"; r=$?
eq "the run pass does not cover --copy: exit 1" "$r" "1"
has "the run pass does not cover --copy: refused as run-only" "$out" "is run-only"
eq "an agent still reads the other secrets" "$(A get GAMMA)" "gamma-value-3"

# run: works, masked by default; --no-mask is refused for it.
yes "run hands it to the command" A run ROKEY -- sh -c 'test "$ROKEY" = ro-value-123'
has "run masks it" "$(A run ROKEY -- sh -c 'printf "%s\n" "$ROKEY"' 2>/dev/null)" "[secret:ROKEY]"
out="$(A run --no-mask ROKEY -- sh -c 'printf "%s" "$ROKEY"' 2>"$T/err")"; r=$?
eq "run --no-mask: exit 1" "$r" "1"
eq "run --no-mask: nothing ran" "$out" ""
has "run --no-mask: says why" "$(cat "$T/err")" "drop --no-mask"
yes "run --no-mask of a plain secret still works" A run --no-mask GAMMA -- true
printf 'login-pw' | S login set site.example >/dev/null 2>&1
yes "a login SPEC beside it (the bash run path) works" \
  A run P=login:site.example ROKEY -- sh -c 'test "$ROKEY" = ro-value-123 && test "$P" = login-pw'
yes "a person's run --no-mask works" S run --no-mask ROKEY -- sh -c 'test "$ROKEY" = ro-value-123'

# The keychain backend in an agent's shell reads a listed name, or every name when there
# is no list (a load before 0.5), from the store, which knows the mark. A stand-in
# `security` serves a cached value, so a read that reached the keychain would succeed.
mkdir -p "$T/fakekc" "$T/state"; rm -f "$T/state/stale"
printf '#!/bin/sh\ncase "$1" in find-generic-password) echo kc-cached-value; exit 0 ;; esac\nexit 1\n' >"$T/fakekc/security"
chmod +x "$T/fakekc/security"
KC() { PATH="$T/fakekc:$PATH" FASTSECRETS_BACKEND=keychain "$@"; }
rc "keychain backend, agent, no run-only list: refused" 1 KC env FASTSECRETS_AGENT=1 "$FS" get ROKEY
printf 'ROKEY\n' >"$T/state/run-only"
rc "keychain backend, agent, listed: refused" 1 KC env FASTSECRETS_AGENT=1 "$FS" get ROKEY
eq "keychain backend, agent, not listed: the keychain answers" "$(KC env FASTSECRETS_AGENT=1 "$FS" get GAMMA)" "kc-cached-value"
eq "keychain backend, a person: the keychain answers" "$(KC "$FS" get ROKEY)" "kc-cached-value"
rm -f "$T/state/run-only"
# load writes that list before any keychain item. This stand-in has no keychain to write
# to, so the load then fails on the first item; the list is already in place.
printf '#!/bin/sh\ncase "$1" in show-keychain-info) exit 0 ;; find-generic-password) exit 44 ;; esac\nexit 1\n' >"$T/fakekc/security"
KC env FASTSECRETS_KEYCHAIN="$T/none.keychain-db" "$FS" load --no-pull >/dev/null 2>&1
eq "keychain load lists the run-only names" "$(cat "$T/state/run-only" 2>&1)" "ROKEY"
rm -f "$T/state/run-only" "$T/state/expires" "$T/state/stale"

# load --render would write it to a file.
rc "an agent's load --render is refused" 1 A load --no-pull --render "$T/r.env"
no "and nothing was written" test -e "$T/r.env"
yes "a person's load --render works" S load --no-pull --render "$T/r.env"

# Writes from an agent's shell: a new value keeps the mark, --no-run-only is refused.
yes "an agent re-sets the value" bash -c "printf 'ro-value-456' | FASTSECRETS_AGENT=1 '$FS' set ROKEY --scope mac"
has "the mark is kept" "$(plain mac)" "#@runonly ROKEY"
eq "the new value landed" "$(S get ROKEY)" "ro-value-456"
before="$(shasum "$FASTSECRETS_DIR/store/mac.env.age")"
out="$(printf 'x' | A set ROKEY --scope mac --no-run-only 2>&1)"; r=$?
eq "an agent's --no-run-only: exit 1" "$r" "1"
has "it asks for the person" "$out" "'fastsecrets set ROKEY --no-run-only --scope mac' in their own terminal"
eq "and changed nothing" "$(shasum "$FASTSECRETS_DIR/store/mac.env.age")" "$before"
has "refused before the value is asked for" "$(A set ROKEY --scope mac --no-run-only </dev/null 2>&1)" "in their own terminal"
printf 'via-edit' >"$T/v"
rc "edit's internal path refuses it too" 1 env FASTSECRETS_AGENT=1 _FASTSECRETS_OP=set _FASTSECRETS_NAME=ROKEY \
  _FASTSECRETS_VALFILE="$T/v" _FASTSECRETS_RUNONLY=0 EDITOR="$BIN/_fastsecrets-apply" "$FS" edit mac
eq "still nothing changed" "$(shasum "$FASTSECRETS_DIR/store/mac.env.age")" "$before"
for v in no 2 yes; do
  rc "edit's internal path refuses _FASTSECRETS_RUNONLY=$v" 1 env FASTSECRETS_AGENT=1 _FASTSECRETS_OP=set _FASTSECRETS_NAME=ROKEY \
    _FASTSECRETS_VALFILE="$T/v" _FASTSECRETS_RUNONLY="$v" EDITOR="$BIN/_fastsecrets-apply" "$FS" edit mac
done
eq "and nothing changed either way" "$(shasum "$FASTSECRETS_DIR/store/mac.env.age")" "$before"
rc "apply itself keeps the mark for any other value" 0 env _FASTSECRETS_OP=set _FASTSECRETS_NAME=ROKEY \
  _FASTSECRETS_VALFILE="$T/v" _FASTSECRETS_RUNONLY=no EDITOR="$BIN/_fastsecrets-apply" "$FS" edit mac
has "the mark survived" "$(plain mac)" "#@runonly ROKEY"
yes "an agent may add the mark" bash -c "printf 'n' | FASTSECRETS_AGENT=1 '$FS' set NEWRO --scope mac --run-only"
rc "and is then refused the value" 1 A get NEWRO

# A person: re-setting keeps the mark, --no-run-only clears it, and the mark travels
# with its secret (one line, written once, dropped by rm and by expiry).
printf 'ro-value-789' | S set ROKEY --scope mac >/dev/null 2>&1
has "a person's plain re-set keeps the mark" "$(plain mac)" "#@runonly ROKEY"
printf 'ro-value-789' | S set ROKEY --scope mac --run-only --ttl 1h >/dev/null 2>&1
eq "the mark is written once" "$(plain mac | grep -c '^#@runonly ROKEY$')" "1"
yes "a person clears it" bash -c "printf 'ro-value-789' | '$FS' set ROKEY --scope mac --no-run-only"
hasnt "the mark is gone" "$(plain mac)" "#@runonly ROKEY"
eq "and an agent reads it again" "$(A get ROKEY)" "ro-value-789"
yes "rm of a run-only secret" S rm NEWRO --scope mac --yes
hasnt "leaves no orphan mark" "$(plain mac)" "#@runonly NEWRO"
printf 'e' | S set GONE --scope mac --run-only --ttl 1s >/dev/null 2>&1
sleep 2
printf 'o' | S set OTHER --scope mac >/dev/null 2>&1
hasnt "a person's write drops an expired run-only secret's mark" "$(plain mac)" "#@runonly GONE"

# Store-level checks accept the mark; edit refuses a malformed one.
printf 'r' | S set ROKEY --scope mac --run-only >/dev/null 2>&1
out="$(S verify --offline 2>&1)"
has "verify accepts a run-only line" "$out" "0 problem(s)"
yes "load accepts it" S load --no-pull
printf '#!/bin/bash\necho "#@runonly 1BAD" >>"$1"\n' >"$T/ed-ro"; chmod +x "$T/ed-ro"
out="$(E "$T/ed-ro" mac 2>&1)"; r=$?
eq "edit refuses a run-only line with a bad name" "$r" "1"
has "and names the line" "$out" "bad name in a run-only line"
# A tab after the tag: the readers would honor it, list, load and set would not see it.
printf '#!/bin/bash\nprintf "#@runonly\\tGAMMA\\n" >>"$1"\n' >"$T/ed-tab"; chmod +x "$T/ed-tab"
out="$(E "$T/ed-tab" mac 2>&1)"; r=$?
eq "edit refuses a tab after #@runonly" "$r" "1"
has "and says why" "$out" "needs a space, not a tab"
eq "and the scope has no such line" "$(plain mac | grep -c "^#@runonly$(printf '\t')")" "0"
eq "GAMMA is still served to an agent" "$(A get GAMMA)" "gamma-value-3"
finish
