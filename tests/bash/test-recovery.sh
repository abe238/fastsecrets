#!/bin/bash
# `recovery` from the bash side: the binary answers it (plan D13). Making, recording,
# enrolling and testing a recovery key, and the stock age drill, are in tests/recovery.rs,
# on post-quantum keys; what is left here is what a shell user meets first.
. "$(dirname "$0")/lib.sh"
mk_store

rc "no subcommand is a usage error" 2 S recovery
rc "an unknown subcommand is a usage error" 2 S recovery bogus
no "it needs a terminal" S recovery init --out "$T/r.age"
no "nothing was written without one" test -e "$T/r.age"
out="$(S recovery test "$T/r.age" 2>&1)"
has "test needs one too" "$out" "needs a terminal"
out="$(FASTSECRETS_AGENT=1 pty -- "$FS" recovery init --out "$T/r.age" 2>&1)"
has "an agent shell is refused" "$out" "refused in an AI agent"
no "and nothing was written there" test -e "$T/r.age"
out="$(S help recovery 2>&1)"
has "help is the binary's usage" "$out" "usage: fastsecrets recovery init [--out FILE] [--own-passphrase]"
finish
