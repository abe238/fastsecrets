#!/bin/bash
# Secrets with a time limit: served until it passes, refused after, dropped on the next write.
. "$(dirname "$0")/lib.sh"
mk_store

yes "set with a time limit" bash -c "printf 'temp-1' | '$FS' set TEMP --scope mac --ttl 1h"
eq "it is served before the limit" "$(S get TEMP)" "temp-1"
has "list shows when it expires" "$(S list)" "EXPIRES"
has "the store carries the limit" "$(plain mac)" "#@expires TEMP "
rc "a bad duration is a usage error" 2 bash -c "printf 'x' | '$FS' set T2 --scope mac --ttl soon"
rc "a zero duration is a usage error" 2 bash -c "printf 'x' | '$FS' set T2 --scope mac --ttl 0s"

# Setting it again with no --ttl makes it permanent.
printf 'temp-2' | S set TEMP --scope mac >/dev/null 2>&1
hasnt "setting again without --ttl removes the limit" "$(plain mac)" "#@expires TEMP"

# A limit that passes during the test. 8 seconds, not 2: on a slow CI machine the set and
# the first get together took longer than 2 seconds, and the value had already expired.
printf 'gone-soon' | S set SHORT --scope mac --ttl 8s >/dev/null 2>&1
eq "served inside the limit" "$(S get SHORT)" "gone-soon"
sleep 9
no "refused after the limit" S get SHORT
has "and it says it expired" "$(S get SHORT 2>&1)" "expired at"
eq "an expired get prints nothing" "$(S get SHORT 2>/dev/null)" ""
has "list marks it" "$(S list)" "EXPIRED"
no "run refuses it too" S run SHORT -- true
has "load does not install it" "$(S load --no-pull 2>&1)" "1 expired"
has "it is still in the store until something writes" "$(plain mac)" "SHORT="

# Any write to the scope drops it.
printf 'other' | S set OTHER --scope mac >/dev/null 2>&1
hasnt "a later write drops the expired secret" "$(plain mac)" "SHORT="
hasnt "and its time limit line" "$(plain mac)" "#@expires SHORT"
eq "the unrelated secrets are untouched" "$(S get GAMMA)" "gamma-value-3"

# purge on demand.
printf 'p' | S set PURGEME --scope all --ttl 1s >/dev/null 2>&1
printf 'k' | S set KEEPME --scope all --ttl 1h >/dev/null 2>&1
sleep 2
yes "purge" S purge
hasnt "purge dropped the expired one" "$(plain all)" "PURGEME"
has "purge kept the one still inside its limit" "$(plain all)" "KEEPME=k"
has "purge with nothing to do says so" "$(S purge 2>&1)" "nothing has expired"
yes "rm of a secret with a limit removes both lines" S rm KEEPME --yes
hasnt "no orphan limit line" "$(plain all)" "#@expires KEEPME"

# The other machine honors the limit too.
mk_server
# 12 seconds: a set, a load on the other machine and a get must all fit inside the limit.
printf 'shared-temp' | S set STEMP --scope all --ttl 12s >/dev/null 2>&1
as_server "$FS" load >/dev/null 2>&1
eq "the server serves it inside the limit" "$(as_server "$FS" get STEMP)" "shared-temp"
sleep 13
no "and refuses it after, with no further sync" as_server "$FS" get STEMP
finish
