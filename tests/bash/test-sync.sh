#!/bin/bash
# The hourly sync: one run logs one line, a failure is recorded with its output, and
# it refuses to install itself from a source checkout. Installed, the job it writes runs
# the binary's 'sync run' at a path with no version in it, and only when that binary is there.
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
git -C "$T/server/.fastsecrets/store" remote set-url origin "$T/gone.git"
rc "a failed run exits non-zero" 1 as_server "$FS" sync run
log="$(cat "$T/server-state/sync.log")"
has "the failure is logged" "$log" "rc=1"
has "with the reason" "$log" "git pull failed"
hasnt "no value is ever in the sync log" "$log" "via-sync"
git -C "$T/server/.fastsecrets/store" remote set-url origin "$T/origin.git"

# Installing from a checkout that is not the store would run that code hourly.
out="$(S sync install 2>&1)"; r=$?
eq "install from another checkout is refused" "$r" "1"
has "and says why" "$out" "run it from the installed fastsecrets"
no "nothing was installed" test -e "$HOME/Library/LaunchAgents/com.fastsecrets.sync.plist"

# ---- sync install from an installed copy (plan D12) ----
# The job runs the binary at a path with no version in it, never a helper script, and only
# when that binary is there. launchctl and crontab are recording stubs inside $T: they log
# or keep the text and load nothing. They are checked to be the ones found before any run.
VER="$(cat "$BIN/VERSION")"
PLIST="$HOME/Library/LaunchAgents/com.fastsecrets.sync.plist"
REC="$T/rec"; mkdir -p "$REC"
printf '#!/bin/sh\necho "launchctl $*" >>"%s/launchctl.log"\nexit 0\n' "$T" >"$REC/launchctl"
printf '#!/bin/sh\ncase "$1" in -l) exit 1 ;; -) cat >"%s/crontab.txt" ;; esac\n' "$T" >"$REC/crontab"
chmod +x "$REC"/*
job() { if is_mac; then cat "$PLIST" 2>/dev/null; else cat "$T/crontab.txt" 2>/dev/null; fi; }
# install PREFIX_HELPERS STATE_DIR: sync install run by the installed helper itself.
SI() { PATH="$REC:$PATH" FASTSECRETS_STATE_DIR="$2" "$1/fastsecrets-sync" install; }
if [ "$(PATH="$REC:$PATH" command -v launchctl)" != "$REC/launchctl" ] || [ "$(PATH="$REC:$PATH" command -v crontab)" != "$REC/crontab" ]; then
  fail "the recording stubs for launchctl and crontab are not the ones found; sync install not run"
  finish; exit 1
fi

IP="$T/inst"; H="$IP/libexec/fastsecrets/$VER"
mkdir -p "$H"; cp "$BIN"/* "$H/"
# No binary at <prefix>/bin/fastsecrets: refused with one line, nothing written.
out="$(SI "$H" "$T/new/state" 2>&1)"; r=$?
eq "install with no binary: exit 1" "$r" "1"
eq "with one line" "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" "1"
has "that names the binary's path" "$out" "$IP/bin/fastsecrets"
no "no job was written" test -n "$(job)"
no "no state dir was made" test -e "$T/new"
# A binary that is not executable: the same.
mkdir -p "$IP/bin"; printf '#!/bin/sh\nexit 0\n' >"$IP/bin/fastsecrets"; chmod 644 "$IP/bin/fastsecrets"
rc "install with a binary that cannot run: exit 1" 1 SI "$H" "$T/new/state"
no "no job was written" test -n "$(job)"
no "no state dir was made" test -e "$T/new"
# The binary is there: the job runs '<prefix>/bin/fastsecrets sync run'.
chmod 755 "$IP/bin/fastsecrets"
out="$(SI "$H" "$T/new/state" 2>&1)"; r=$?
eq "install: exit 0" "$r" "0"
if is_mac; then
  has "the job runs the binary's sync run" "$(job)" "<array><string>$IP/bin/fastsecrets</string><string>sync</string><string>run</string></array>"
  has "launchctl loaded that file" "$(cat "$T/launchctl.log")" "bootstrap gui/$(id -u) $PLIST"
else
  has "the job runs the binary's sync run" "$(job)" "17 * * * * $IP/bin/fastsecrets sync run >/dev/null 2>&1 # fastsecrets-sync"
fi
hasnt "no version number in the job" "$(job)" "$VER"
hasnt "no helper folder in the job" "$(job)" "libexec"
# _private_dir made the missing state dir, mode 700.
eq "the state dir was made private" "$(ls -ld "$T/new/state" | cut -c1-10)" "drwx------"
yes "and the install time recorded" test -s "$T/new/state/sync-installed"
rm -f "$PLIST" "$T/crontab.txt"

# Homebrew: the job runs the stable opt/ link, never the versioned Cellar path, and only
# when that link leads to a binary.
K="$T/brew/Cellar/fastsecrets/$VER"; HB="$K/libexec/fastsecrets/$VER"
mkdir -p "$HB" "$K/bin" "$T/brew/opt"; cp "$BIN"/* "$HB/"
printf '#!/bin/sh\nexit 0\n' >"$K/bin/fastsecrets"; chmod 755 "$K/bin/fastsecrets"
rc "Homebrew with no opt link: exit 1" 1 SI "$HB" "$T/brew-state"
no "no job was written" test -n "$(job)"
ln -s "$K" "$T/brew/opt/fastsecrets"
rc "Homebrew: exit 0" 0 SI "$HB" "$T/brew-state"
has "the job runs the opt link" "$(job)" "$T/brew/opt/fastsecrets/bin/fastsecrets"
hasnt "never the Cellar folder" "$(job)" "Cellar"
rm -f "$PLIST" "$T/crontab.txt"
finish
