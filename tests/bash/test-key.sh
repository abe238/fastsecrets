#!/bin/bash
# This machine's key, through the command as a person runs it. `key` is answered by the
# binary (plan D13); its own tests are in tests/key.rs, and the chip key's in the chip
# test files. Here: the commands as the bash side and a person see them.
. "$(dirname "$0")/lib.sh"

rc "showing a key that does not exist fails" 1 S key
has "and says how to make one" "$(S key 2>&1)" "fastsecrets key new"
pub="$(S key new --file 2>/dev/null)"
has "new --file prints a public key" "$pub" "age1pq1"
eq "it is private" "$(ls -l "$FASTSECRETS_KEY" | cut -c1-10)" "-rw-------"
eq "show prints the same public key" "$(S key 2>/dev/null)" "$pub"
has "show says what kind it is" "$(S key 2>&1 >/dev/null)" "plain key file"
# The library asks the binary, resolved first as every command does.
eq "the bash side reads the same public key" "$(/bin/bash -c '. "$1/_fastsecrets-lib"; _fs_start "fastsecrets test"; _pubkey' sh "$BIN")" "$pub"
eq "and the same kind" "$(/bin/bash -c '. "$1/_fastsecrets-lib"; _fs_start "fastsecrets test"; _key_kind "$(_pubkey)"' sh "$BIN")" "file"
no "an existing key is never replaced" S key new --file
eq "and it was not" "$(S key 2>/dev/null)" "$pub"
rc "an unknown argument is a usage error" 2 S key nope
rc "help for key" 0 S help key
has "and it is the binary's" "$(S help key)" "usage: fastsecrets key"

# A classic chip key (0.x, age-plugin-se) is refused by name, and nothing of the file shows.
mkdir -p "$T/fake"; printf '# created: now\n# public key: age1tag1fakefakefake\nAGE-PLUGIN-SE-1FAKE\n' >"$T/fake/key"
rc "a classic chip key is refused" 1 env FASTSECRETS_KEY="$T/fake/key" "$FS" key
out="$(FASTSECRETS_KEY="$T/fake/key" "$FS" key 2>&1)"
has "with the reason" "$out" "a classic chip key"
hasnt "and none of the file" "$out" "FAKE"

# A helper started without the binary's path stops with one line and makes nothing.
H3="$T/nobin"; mkdir -p "$H3"
out="$(env -u _FASTSECRETS_BIN FASTSECRETS_DIR="$H3/store" FASTSECRETS_KEY="$H3/key.txt" "$BIN/fastsecrets-init" --file 2>&1)"; r=$?
eq "init without _FASTSECRETS_BIN fails" "$r" "1"
has "and says why" "$out" "_FASTSECRETS_BIN"
no "and made no key" test -e "$H3/key.txt"
out="$(_FASTSECRETS_BIN=fastsecrets FASTSECRETS_DIR="$H3/store" FASTSECRETS_KEY="$H3/key.txt" "$BIN/fastsecrets-init" --file 2>&1)"; r=$?
eq "a name that is not a full path is refused too (never looked up on PATH)" "$r" "1"
no "and made no key" test -e "$H3/key.txt"
finish
