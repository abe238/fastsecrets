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
eq "under masking too" "$( (umask 022; FASTSECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'umask; printf %s "${LC_ALL-unset}"' 2>/dev/null) | tr '\n' ' ')" "0022 unset"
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
out="$(FASTSECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'echo "v=$ALPHA"' 2>/dev/null)"
eq "in an agent shell, a printed secret is hidden" "$out" "v=[secret:ALPHA]"
out="$(FASTSECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'echo "err=$ALPHA" >&2' 2>&1 >/dev/null)"
has "stderr is hidden too" "$out" "err=[secret:ALPHA]"
hasnt "and the value is not in stderr" "$out" "alpha-value-1"
has "it says that it hid something" "$out" "hid 1 secret value"
out="$(FASTSECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'echo to-out; echo to-err >&2' 2>/dev/null)"
eq "stdout and stderr stay separate" "$out" "to-out"
out="$(FASTSECRETS_AGENT=1 "$FS" run X=ALPHA -- sh -c 'echo "$X $X"' 2>/dev/null)"
eq "a renamed variable is hidden under its variable name, every time" "$out" "[secret:X] [secret:X]"
out="$(FASTSECRETS_AGENT=1 "$FS" run BETA -- sh -c 'echo "[$BETA]"' 2>/dev/null)"
eq "a value with spaces is hidden" "$out" "[[secret:BETA]]"
out="$(FASTSECRETS_AGENT=1 "$FS" run P=login:example.com -- sh -c 'echo "$P"' 2>/dev/null)"
eq "a login password is hidden" "$out" "[secret:P]"
out="$(FASTSECRETS_AGENT=1 "$FS" run TINY -- sh -c 'echo "$TINY"' 2>/dev/null)"
eq "a value under 6 characters is left alone (it would match too much)" "$out" "short"
out="$(FASTSECRETS_AGENT=1 "$FS" run --no-mask ALPHA -- sh -c 'echo "$ALPHA"' 2>/dev/null)"
eq "--no-mask turns it off" "$out" "alpha-value-1"
out="$(S run --mask ALPHA -- sh -c 'echo "$ALPHA"' 2>/dev/null)"
eq "--mask turns it on anywhere" "$out" "[secret:ALPHA]"
FASTSECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'exit 9' >/dev/null 2>&1
eq "the exit status survives masking" "$?" "9"
FASTSECRETS_AGENT=1 "$FS" run ALPHA -- no-such-command-xyz >/dev/null 2>&1
eq "a missing command under masking" "$?" "127"
eq "stdin reaches the command under masking" "$(printf 'piped' | FASTSECRETS_AGENT=1 "$FS" run ALPHA -- cat 2>/dev/null)" "piped"
out="$(FASTSECRETS_AGENT=1 "$FS" run ALPHA -- sh -c 'printf "no newline $ALPHA"' 2>/dev/null)"
eq "output with no final newline is hidden and kept" "$out" "no newline [secret:ALPHA]"
# perl settings in the caller's environment must not switch the filter off.
printf 'pässwörd-secret' | S set UNI --scope mac >/dev/null 2>&1
out="$(PERL_UNICODE='' FASTSECRETS_AGENT=1 "$FS" run UNI -- sh -c 'echo "$UNI"' 2>/dev/null)"
eq "a non-ASCII value is hidden even with PERL_UNICODE set" "$out" "[secret:UNI]"
out="$(PERL5OPT=-C FASTSECRETS_AGENT=1 "$FS" run UNI -- sh -c 'echo "$UNI"' 2>/dev/null)"
eq "and with PERL5OPT=-C" "$out" "[secret:UNI]"
rc "a name with a backslash is a usage error" 2 S get 'A\102'
# A value full of regex characters must be matched literally.
printf 'a.b*c[d]+(e)|f$' | S set REGEXY --scope mac >/dev/null 2>&1
out="$(FASTSECRETS_AGENT=1 "$FS" run REGEXY -- sh -c 'echo "$REGEXY axbxc"' 2>/dev/null)"
eq "regex characters in a value are literal" "$out" "[secret:REGEXY] axbxc"

# A requested variable that this tool itself reads must not change how the next secret is
# read, and its value must never show up in an error message. Checked by count, so a
# failure here prints no value.
printf '%s\n' 'alpha-value-1' >"$T/needle"
mkdir "$T/cwd"; pushd "$T/cwd" >/dev/null
for v in FASTSECRETS_KEY FASTSECRETS_DIR FASTSECRETS_STATE_DIR FASTSECRETS_BACKEND HOME PATH; do
  out="$(S run "$v=ALPHA" G=GAMMA -- /bin/sh -c 'printf %s "$G"' 2>"$T/err")"; code=$?
  eq "$v=NAME then another secret: exit status" "$code" "0"
  eq "$v=NAME then another secret: the command got the second secret" "$([ "$out" = gamma-value-3 ] && echo yes || echo no)" "yes"
  eq "$v=NAME then another secret: the value is not in stderr" "$(grep -c -F -f "$T/needle" "$T/err")" "0"
  eq "$v=NAME: the command got the first secret under that name" \
     "$(S run "$v=ALPHA" G=GAMMA -- /usr/bin/env 2>/dev/null | grep -c -x -F "$v=alpha-value-1")" "1"
done
# FASTSECRETS_STATE_DIR=NAME used to make the next read write its access log into a directory
# named after the value, in the current directory.
eq "nothing was created in the current directory" "$(ls -A | wc -l | tr -d ' ')" "0"
popd >/dev/null
rm -f "$T/needle" "$T/err"

has "run is logged as run" "$(cat "$T/state/access.log")" "$(printf 'run\tALPHA')"

# ---- --env-file: a committed file that names secrets and holds no values ----
# The same rules and messages as the native run (tests/run.rs).
mkdir "$T/ef"; pushd "$T/ef" >/dev/null || exit 1
printf '# what app.py needs\n\nA=fastsecrets://ALPHA\n \t\n#G=fastsecrets://BETA\nG=fastsecrets://GAMMA' >app
eq "an env file: the command gets its secrets (no newline after the last line)" \
   "$(S run --env-file app -- sh -c 'printf %s "$A/$G/${ALPHA-unset}"')" "alpha-value-1/gamma-value-3/unset"
printf 'A=fastsecrets://ALPHA\nB=fastsecrets://BETA\n' >one
printf 'A=fastsecrets://GAMMA\n' >two
eq "a later file wins" "$(S run --env-file one --env-file two -- sh -c 'printf %s "$A|$B"')" "gamma-value-3|beta value with spaces"
eq "in either order" "$(S run --env-file two --env-file one -- sh -c 'printf %s "$A|$B"')" "alpha-value-1|beta value with spaces"
eq "a SPEC before the files wins" "$(S run A=TINY --env-file one --env-file two -- sh -c 'printf %s "$A"')" "short"
eq "a SPEC after the file wins" "$(S run --env-file two A=TINY -- sh -c 'printf %s "$A"')" "short"
eq "a website login SPEC beside an env file" \
   "$(S run --env-file two P=login:example.com -- sh -c 'printf %s "$A|$P"')" "gamma-value-3|pw-for-site-9"
: >"$T/state/access.log"
S run --env-file two ALPHA -- true
eq "the file's names are logged first, then the command line's" \
   "$(cut -f2,3 "$T/state/access.log" | tr '\t\n' ': ')" "run:GAMMA run:ALPHA "
out="$(FASTSECRETS_AGENT=1 "$FS" run --env-file app -- sh -c 'echo "$A"' 2>/dev/null)"
eq "masked under the file's VAR" "$out" "[secret:A]"
printf 'A=fastsecrets://NOPE\n' >gone
rc "a missing name in a file exits 1" 1 S run --env-file gone A=ALPHA -- touch "$T/ran"
no "and the command was not run" test -e "$T/ran"
# Refused: exit 2, file and line named, the line never echoed, nothing read or run.
pasted=sk-pasted-by-mistake-0123456789
: >"$T/state/access.log"
ef_refused() {  # DESC WANT BODY (printf format)
  local err
  # shellcheck disable=SC2059  # BODY is a printf format on purpose (\n, \r, \0)
  printf "$3" >f
  for extra in "" "--env-file app"; do
    # shellcheck disable=SC2086
    err="$(S run $extra --env-file f GAMMA -- touch "$T/ran" 2>&1 >/dev/null)"
    eq "$1: exit status $extra" "$?" "2"
    has "$1: the message $extra" "$err" "fastsecrets run: $2"
    hasnt "$1: no pasted value in the message" "$err" "$pasted"
    no "$1: the command was not run" test -e "$T/ran"
  done
}
ef_refused "a literal value" "f:2: the value is not fastsecrets://SECRET_NAME; a literal value is never used" "A=fastsecrets://ALPHA\nTOKEN=$pasted\n"
ef_refused "a bare value" "f:1: expected VAR=fastsecrets://SECRET_NAME" "$pasted\n"
ef_refused "a value ending in =" "f:1: expected VAR=fastsecrets://SECRET_NAME" "$pasted==\n"
ef_refused "a bad VAR" "f:1: expected VAR=fastsecrets://SECRET_NAME" "bad-var=fastsecrets://ALPHA\n"
ef_refused "export" "f:1: expected VAR=fastsecrets://SECRET_NAME" "export A=fastsecrets://ALPHA\n"
ef_refused "leading spaces" "f:1: expected VAR=fastsecrets://SECRET_NAME" "  A=fastsecrets://ALPHA\n"
ef_refused "no VAR" "f:1: expected VAR=fastsecrets://SECRET_NAME" "=fastsecrets://ALPHA\n"
ef_refused "quotes" "f:1: the value is not fastsecrets://SECRET_NAME" "A=\"fastsecrets://ALPHA\"\n"
ef_refused "an empty value" "f:1: the value is not fastsecrets://SECRET_NAME" "A=\n"
ef_refused "a bare name" "f:1: the value is not fastsecrets://SECRET_NAME" "A=ALPHA\n"
ef_refused "a login" "f:1: website logins are not supported in an env file" "P=login:example.com\n"
ef_refused "a login after the scheme" "f:1: website logins are not supported in an env file" "P=fastsecrets://login:example.com:username\n"
ef_refused "a bad name" "f:1: the secret name after fastsecrets:// is not valid" "A=fastsecrets://bad-name\n"
ef_refused "no name" "f:1: the secret name after fastsecrets:// is not valid" "A=fastsecrets://\n"
ef_refused "a trailing space" "f:1: the secret name after fastsecrets:// is not valid" "A=fastsecrets://ALPHA \n"
ef_refused "a CRLF line" "f:1: the secret name after fastsecrets:// is not valid" "A=fastsecrets://ALPHA\r\n"
ef_refused "a VAR set twice" "f:4: A is set twice in this file (first on line 2)" "# x\nA=fastsecrets://ALPHA\n\nA=fastsecrets://GAMMA\n"
ef_refused "a NUL byte" "env file 'f' contains a NUL byte" "A=fastsecrets://AL\0PHA\n"
eq "a refused env file reads nothing" "$(wc -c <"$T/state/access.log" | tr -d ' ')" "0"
mkdir folder
err="$(S run --env-file no-such-file -- true 2>&1)"; eq "a missing file: exit" "$?" "2"
has "a missing file: the message" "$err" "cannot read env file 'no-such-file'"
err="$(S run --env-file folder -- true 2>&1)"; eq "a folder: exit" "$?" "2"
has "a folder: the message" "$err" "cannot read env file 'folder'"
err="$(S run --env-file /dev/null -- true 2>&1)"; eq "not a regular file: exit" "$?" "2"
has "not a regular file: the message" "$err" "cannot read env file '/dev/null'"
printf 'A=fastsecrets://ALPHA\n' >locked; chmod 000 locked
if [ "$(id -u)" != 0 ]; then  # root reads it anyway
  err="$(S run --env-file locked -- true 2>&1)"; eq "an unreadable file: exit" "$?" "2"
  has "an unreadable file: the message" "$err" "cannot read env file 'locked'"
fi
chmod 600 locked
for nm in - -x; do
  printf 'A=fastsecrets://ALPHA\n' >"$nm"
  eq "a file named '$nm' is a file" "$(S run --env-file "$nm" -- sh -c 'printf %s "$A"' 2>&1)" "alpha-value-1"
done
printf 'A=fastsecrets://AL\0PHA\n' >-
rc "a file named '-' with a NUL byte" 2 S run --env-file - -- true
for a in "" "--"; do
  err="$(S run --env-file "$a" -- true 2>&1)"; eq "--env-file '$a': exit" "$?" "2"
  has "--env-file '$a': the message" "$err" "--env-file needs a file name"
done
err="$(S run --env-file 2>&1)"; eq "--env-file last: exit" "$?" "2"
has "--env-file last: the message" "$err" "--env-file needs a file name"
printf '# nothing yet\n\n' >empty
err="$(S run --env-file empty -- true 2>&1)"; eq "an empty file and no SPEC: exit" "$?" "2"
has "an empty file and no SPEC: the message" "$err" "name at least one secret"
popd >/dev/null || exit 1
finish
