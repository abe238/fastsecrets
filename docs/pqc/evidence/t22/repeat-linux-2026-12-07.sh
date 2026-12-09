#!/bin/bash
# repeat.sh - one repeat of a recorded run that did not count because of the load, by the
# rule of crates/assurance/results/LINUX.md. Runs on the server after series.sh is over.
# Usage: repeat.sh FILE COUNT ESTIMATE_SECONDS
# Needs T22_RUSTC, T22_COMMIT, T22_BUILT as series.sh did. Appends its lines to series.log
# and takes the time already used from that log, so the two hours stay one budget.
set -u
cd "$(dirname "$0")" || exit 1
SHA=249a61be54088b2e7d4736a66a225c4a19a07221e425571081a1138db40ddc4b
BUDGET=7200
CEIL=4
f="results/$1"; n="$2"; est="$3"
: "${T22_RUSTC:?}" "${T22_COMMIT:?}" "${T22_BUILT:?}"
export T22_RUSTC T22_COMMIT T22_BUILT
log() { echo "series: $*" >> series.log; }
steal() { awk '/^cpu / { print $9 }' /proc/stat; }
load1() { cut -d' ' -f1 /proc/loadavg; }
over() { awk -v l="$(load1)" -v c="$CEIL" 'BEGIN { exit !(l > c) }'; }

grep -q '^series: complete$' series.log || { echo "repeat: the series is not complete"; exit 1; }
if kill -0 "$(cat series.pid)" 2>/dev/null; then echo "repeat: the series process is still there"; exit 1; fi
[ ! -e "$f" ] || { echo "repeat: $f exists already"; exit 1; }
[ "$(sha256sum target/release/timing | cut -d' ' -f1)" = "$SHA" ] || { echo "repeat: the program's hash differs"; exit 1; }
used="$(grep -o 'used [0-9]* of 7200 s' series.log | tail -n 1 | cut -d' ' -f2)"
case "$used" in ''|*[!0-9]*) echo "repeat: no time-used figure in the log"; exit 1 ;; esac
left=$((BUDGET - used))
[ $((est * 115 / 100)) -le "$left" ] || { log "budget: $left s left, $f needs about $est s: not started"; echo "repeat: not enough time left"; exit 2; }
echo $$ > repeat.pid
w=0
while over; do
  [ "$w" -lt 900 ] || { log "stop: load above $CEIL for 15 minutes before $f"; exit 3; }
  sleep 30; w=$((w + 30))
done
t0=$(date +%s); s0=$(steal)
log "start $f at $(date -u +%H:%M:%S) UTC, load $(load1), waited $w s for load, $left s of the two hours left"
timeout "$left" bash ./record-timing.sh "$f" "$n"
rc=$?
t1=$(date +%s); s1=$(steal)
used=$((used + t1 - t0))
log "end $f rc=$rc at $(date -u +%H:%M:%S) UTC, load $(load1), wall $((t1 - t0)) s, steal ticks $((s1 - s0)), used $used of $BUDGET s"
log "repeat over"
exit "$rc"
