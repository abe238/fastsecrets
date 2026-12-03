#!/bin/bash
# --copy: onto a private pasteboard, cleared after the window, never wiping what the
# user copied since. Never touches the real clipboard.
. "$(dirname "$0")/lib.sh"
is_mac || skip "no clipboard on a headless machine"
system_tests || skip "reads the real clipboard to prove it untouched; opt in with FASTSECRETS_TEST_SYSTEM=1"
. "$BIN/_fastsecrets-lib"
mk_store
real_before="$(pbpaste 2>/dev/null | shasum -a 256)"

out="$(S get ALPHA --copy 2>&1)"
eq "--copy prints no value" "$(S get ALPHA --copy 2>/dev/null)" ""
hasnt "not even on stderr" "$out" "alpha-value-1"
has "it says the clipboard was filled" "$out" "copied to the clipboard"
eq "the value is on the pasteboard" "$(_clip paste)" "alpha-value-1"
sleep 3
eq "it is cleared after the window" "$(_clip paste)" ""

S get BETA --copy >/dev/null 2>&1
printf 'the user copied this' | _clip copy >/dev/null
sleep 3
eq "something copied since is not wiped" "$(_clip paste)" "the user copied this"

printf 'login-pw-1' | S login set site.example --user u >/dev/null 2>&1
S login get site.example --copy >/dev/null 2>&1
eq "a login password can be copied" "$(_clip paste)" "login-pw-1"
S login get site.example --field username --copy >/dev/null 2>&1
eq "and any field" "$(_clip paste)" "u"
rc "copying a missing secret fails" 1 S get NOPE --copy
has "a copy is logged" "$(cat "$T/state/access.log")" "$(printf 'copy\tALPHA')"
_clip clear
eq "the real clipboard was never touched" "$(pbpaste 2>/dev/null | shasum -a 256)" "$real_before"
finish
