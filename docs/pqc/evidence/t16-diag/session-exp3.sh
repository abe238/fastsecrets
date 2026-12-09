#!/bin/bash
# T16 diagnosis, variants (DIAG-ONLY binary exp/fastsecrets): one throwaway post-quantum chip key (u19tool, the real helper; key file
# mode 600 in a temp folder), then N traced reads with the option of 5.9 off and N on,
# shell only. Keeps each read's trace lines (phase names and times only; the value is
# compared, never logged). Removes the helper, the key file and the folder at the end.
# Usage: session.sh N
set -u
A=<scratch>/t16diag
P=$A/default
T=<scratch>/atmac/u19tool/target/release/u19tool
n="$1"; D="$A/run.$$"; L="$A/session-exp3.log"
helpers() { /usr/bin/pgrep -f "serve $D/state-on" 2>/dev/null; }
cleanup() {
  for p in $(helpers); do /bin/kill -TERM "$p" 2>/dev/null; done
  for i in 1 2 3 4 5 6 7 8 9 10; do [ -z "$(helpers)" ] && break; /bin/sleep 0.5; done
  for p in $(helpers); do /bin/kill -KILL "$p" 2>/dev/null; done
  /bin/rm -rf "$D"
  if [ -e "$D" ]; then echo "CLEANUP: $D STILL THERE" >> "$L"; else echo "cleanup: helper ended, key file and folder removed" >> "$L"; fi
  [ -n "$(helpers)" ] && echo "CLEANUP: A HELPER IS STILL RUNNING" >> "$L"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
: > "$L"
echo "start $(/bin/date -u +%H:%M:%S), load $(/usr/sbin/sysctl -n vm.loadavg), prefix $(/usr/bin/sed -n 's/^commit: //p' "$P/build-info.txt")" >> "$L"
"$T" make "$D" "$P/libexec/fastsecrets/0.6.0/_fastsecrets-chip" "$A/exp/fastsecrets3" 0.6.0 2>> "$L" || { echo "make failed" >> "$L"; exit 1; }
/bin/mkdir -m 700 "$D/state-on" "$D/state-off" && : > "$D/state-on/chip-helper.on"
ms() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.3f", time*1000'; }
one() { # MODE INDEX ORDER EXIT NOCTX
  local st="$D/state-$1"
  local t0 t1 v rc
  t0=$(ms)
  v="$(/usr/bin/env -i HOME="$D/home" FASTSECRETS_DIR="$D/home/.fastsecrets/store" FASTSECRETS_KEY="$D/key.txt" \
    FASTSECRETS_STATE_DIR="$st" FASTSECRETS_TRACE=1 FASTSECRETS_DIAG_ORDER="$3" FASTSECRETS_DIAG_EXIT="$4" FASTSECRETS_DIAG_NOCTX="$5" __CF_USER_TEXT_ENCODING="${__CF_USER_TEXT_ENCODING:-}" PATH=/usr/bin:/bin \
    "$D/bin/fastsecrets" get CHIP_DUMMY 2>"$D/err")"; rc=$?
  t1=$(ms)
  local ok=no; [ "$v" = "u19-made-up-value" ] && ok=yes; unset v
  echo "read $1-$3-$4-noctx$5 $2 rc=$rc ok=$ok wall_ms=$(/usr/bin/perl -e "printf '%.2f', $t1-$t0")" >> "$L"
  /usr/bin/grep '^trace:' "$D/err" >> "$L"
  /usr/bin/grep -v '^trace:' "$D/err" | /usr/bin/head -2 | /usr/bin/sed 's/^/stderr: /' >> "$L"
}
for i in $(seq 1 "$n"); do one off "$i" par spin 0; one off "$i" par spin 1; one on "$i" par ms 0; one on "$i" par ms 1; one on "$i" answer-first ms 1; done
echo "end $(/bin/date -u +%H:%M:%S), load $(/usr/sbin/sysctl -n vm.loadavg)" >> "$L"
