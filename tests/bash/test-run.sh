#!/bin/bash
# fastsecrets run: a command gets secrets in its environment, and in an agent's shell
# anything it prints that contains one is hidden.
. "$(dirname "$0")/lib.sh"
mk_store
printf 'short' | S set TINY --scope mac >/dev/null 2>&1
printf 'pw-for-site-9' | S login set example.com --user alice >/dev/null 2>&1

eq "the command sees the secret" "$(S run ALPHA -- sh -c 'printf %s "$ALPHA"')" "alpha-value-1"
eq "VAR=NAME renames it" "$(S run TOKEN=ALPHA -- sh -c 'printf %s "$TOKEN"')" "alpha-value-1"
eq "several secrets at once" "$(S run ALPHA G=GAMMA -- sh -c 'printf %s "$ALPHA/$G"')" "alpha-value-1/gamma-value-3"
eq "a login password" "$(S run P=login:example.com -- sh -c 'printf %s "$P"')" "pw-for-site-9"
eq "a login field" "$(S run U=login:example.com:username -- sh -c 'printf %s "$U"')" "alice"
eq "arguments reach the command intact" "$(S run ALPHA -- sh -c 'printf "%s|" "$@"' x 'a b' '$c' '')" "a b|\$c||"
eq "stdin reaches the command" "$(printf 'from-stdin' | S run ALPHA -- cat)" "from-stdin"
rc "the command's exit status is kept" 7 S run ALPHA -- sh -c 'exit 7'
# The command gets the caller's settings, not the ones this tool works under.
eq "the command keeps the caller's umask" "$( (umask 022; S run ALPHA -- sh -c umask) )" "0022"
eq "the command keeps the caller's locale" "$(LC_ALL=en_US.UTF-8 "$FS" run ALPHA -- sh -c 'printf %s "$LC_ALL"')" "en_US.UTF-8"
eq "an unset locale stays unset" "$(S run ALPHA -- sh -c 'printf %s "${LC_ALL-unset}"')" "unset"
eq "under masking too" "$( (umask 022; SECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'umask; printf %s "${LC_ALL-unset}"' 2>/dev/null) | tr '\n' ' ')" "0022 unset"
eq "the command's PATH is not altered" "$(S run ALPHA -- sh -c 'printf %s "$PATH"')" "$PATH"
rc "a command that is not found" 127 S run ALPHA -- no-such-command-xyz

# Nothing runs with half of what it asked for.
rm -f "$T/ran"
rc "a missing secret exits 1" 1 S run ALPHA NOPE -- touch "$T/ran"
no "and the command was not run" test -e "$T/ran"
rc "no command is a usage error" 2 S run ALPHA
rc "no secret is a usage error" 2 S run -- true
rc "a bad variable name is a usage error" 2 S run 'bad-var=ALPHA' -- true
rc "a login needs a variable name" 2 S run login:example.com -- true

# The value is in the environment, never on a command line.
S run ALPHA -- sh -c 'sleep 3' & p=$!
sleep 1
args="$(ps -axo args | grep -v grep)"
wait "$p"
hasnt "the value never appears in any process's arguments" "$args" "alpha-value-1"

# ---- masking ----
eq "outside an agent shell, output is untouched" "$(S run ALPHA -- sh -c 'echo "v=$ALPHA"')" "v=alpha-value-1"
out="$(SECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'echo "v=$ALPHA"' 2>/dev/null)"
eq "in an agent shell, a printed secret is hidden" "$out" "v=[secret:ALPHA]"
out="$(SECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'echo "err=$ALPHA" >&2' 2>&1 >/dev/null)"
has "stderr is hidden too" "$out" "err=[secret:ALPHA]"
hasnt "and the value is not in stderr" "$out" "alpha-value-1"
has "it says that it hid something" "$out" "hid 1 secret value"
out="$(SECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'echo to-out; echo to-err >&2' 2>/dev/null)"
eq "stdout and stderr stay separate" "$out" "to-out"
out="$(SECRETS_AGENT=1 "$FS" run X=ALPHA -- sh -c 'echo "$X $X"' 2>/dev/null)"
eq "a renamed variable is hidden under its variable name, every time" "$out" "[secret:X] [secret:X]"
out="$(SECRETS_AGENT=1 "$FS" run BETA -- sh -c 'echo "[$BETA]"' 2>/dev/null)"
eq "a value with spaces is hidden" "$out" "[[secret:BETA]]"
out="$(SECRETS_AGENT=1 "$FS" run P=login:example.com -- sh -c 'echo "$P"' 2>/dev/null)"
eq "a login password is hidden" "$out" "[secret:P]"
out="$(SECRETS_AGENT=1 "$FS" run TINY -- sh -c 'echo "$TINY"' 2>/dev/null)"
eq "a value under 6 characters is left alone (it would match too much)" "$out" "short"
out="$(SECRETS_AGENT=1 "$FS" run --no-mask ALPHA -- sh -c 'echo "$ALPHA"' 2>/dev/null)"
eq "--no-mask turns it off" "$out" "alpha-value-1"
out="$(S run --mask ALPHA -- sh -c 'echo "$ALPHA"' 2>/dev/null)"
eq "--mask turns it on anywhere" "$out" "[secret:ALPHA]"
SECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'exit 9' >/dev/null 2>&1
eq "the exit status survives masking" "$?" "9"
SECRETS_AGENT=1 "$FS" run ALPHA -- no-such-command-xyz >/dev/null 2>&1
eq "a missing command under masking" "$?" "127"
eq "stdin reaches the command under masking" "$(printf 'piped' | SECRETS_AGENT=1 "$FS" run ALPHA -- cat 2>/dev/null)" "piped"
out="$(SECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'printf "no newline $ALPHA"' 2>/dev/null)"
eq "output with no final newline is hidden and kept" "$out" "no newline [secret:ALPHA]"
# perl settings in the caller's environment must not switch the filter off.
printf 'pässwörd-secret' | S set UNI --scope mac >/dev/null 2>&1
out="$(PERL_UNICODE='' SECRETS_AGENT=1 "$FS" run UNI -- sh -c 'echo "$UNI"' 2>/dev/null)"
eq "a non-ASCII value is hidden even with PERL_UNICODE set" "$out" "[secret:UNI]"
out="$(PERL5OPT=-C SECRETS_AGENT=1 "$FS" run UNI -- sh -c 'echo "$UNI"' 2>/dev/null)"
eq "and with PERL5OPT=-C" "$out" "[secret:UNI]"
rc "a name with a backslash is a usage error" 2 S get 'A\102'
# A value full of regex characters must be matched literally.
printf 'a.b*c[d]+(e)|f$' | S set REGEXY --scope mac >/dev/null 2>&1
out="$(SECRETS_AGENT=1 "$FS" run REGEXY -- sh -c 'echo "$REGEXY axbxc"' 2>/dev/null)"
eq "regex characters in a value are literal" "$out" "[secret:REGEXY] axbxc"

# A requested variable that this tool itself reads must not change how the next secret is
# read, and its value must never show up in an error message. Checked by count, so a
# failure here prints no value.
printf '%s\n' 'alpha-value-1' >"$T/needle"
mkdir "$T/cwd"; pushd "$T/cwd" >/dev/null
for v in AGE_KEY SECRETS_DIR SECRETS_STATE_DIR SECRETS_BACKEND HOME PATH; do
  out="$(S run "$v=ALPHA" G=GAMMA -- /bin/sh -c 'printf %s "$G"' 2>"$T/err")"; code=$?
  eq "$v=NAME then another secret: exit status" "$code" "0"
  eq "$v=NAME then another secret: the command got the second secret" "$([ "$out" = gamma-value-3 ] && echo yes || echo no)" "yes"
  eq "$v=NAME then another secret: the value is not in stderr" "$(grep -c -F -f "$T/needle" "$T/err")" "0"
  eq "$v=NAME: the command got the first secret under that name" \
     "$(S run "$v=ALPHA" G=GAMMA -- /usr/bin/env 2>/dev/null | grep -c -x -F "$v=alpha-value-1")" "1"
done
# SECRETS_STATE_DIR=NAME used to make the next read write its access log into a directory
# named after the value, in the current directory.
eq "nothing was created in the current directory" "$(ls -A | wc -l | tr -d ' ')" "0"
popd >/dev/null
rm -f "$T/needle" "$T/err"

has "run is logged as run" "$(cat "$T/state/access.log")" "$(printf 'run\tALPHA')"
finish
