#!/bin/bash
# The hourly sync: one run logs one line, a failure is recorded with its output, and
# it refuses to install itself from a source checkout.
. "$(dirname "$0")/lib.sh"
mk_store
mk_server

rc "no subcommand is a usage error" 2 S sync
rc "an unknown subcommand is a usage error" 2 S sync nope
has "status before any run" "$(S sync status 2>&1)" "no successful sync recorded"

yes "a run succeeds" as_server "$FS" sync run
log="$(cat "$T/server-state/sync.log")"
has "it logs one line with the result" "$log" "rc=0 verified"
eq "one line per run" "$(wc -l <"$T/server-state/sync.log" | tr -d ' ')" "1"
yes "it records when it last synced" test -s "$T/server-state/last-sync"
has "status shows the last success" "$(as_server "$FS" sync status 2>&1)" "last success"
eq "the log is private" "$(ls -l "$T/server-state/sync.log" | cut -c1-10)" "-rw-------"

# A sync brings a change across with nobody running 'fastsecrets load'.
printf 'via-sync' | S set VIASYNC --scope all >/dev/null 2>&1
as_server "$FS" sync run >/dev/null 2>&1
eq "a sync run picks up a new secret" "$(as_server "$FS" get VIASYNC)" "via-sync"

# A failing run is recorded, with why, and exits non-zero.
git -C "$T/server/.config/fastsecrets" remote set-url origin "$T/gone.git"
rc "a failed run exits non-zero" 1 as_server "$FS" sync run
log="$(cat "$T/server-state/sync.log")"
has "the failure is logged" "$log" "rc=1"
has "with the reason" "$log" "git pull failed"
hasnt "no value is ever in the sync log" "$log" "via-sync"
git -C "$T/server/.config/fastsecrets" remote set-url origin "$T/origin.git"

# Installing from a checkout that is not the store would run that code hourly.
out="$(S sync install 2>&1)"; r=$?
eq "install from another checkout is refused" "$r" "1"
has "and says why" "$out" "run it from the installed fastsecrets"
no "nothing was installed" test -e "$HOME/Library/LaunchAgents/com.fastsecrets.sync.plist"
finish
