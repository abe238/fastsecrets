#!/bin/bash
# arms.sh - the Linux arms run of crates/assurance/results/LINUX-ARMS.md. Runs on the
# server, from the temporary folder that holds the program and diagnose-timing.sh.
# Needs T22_RUSTC, T22_COMMIT, T22_BUILT. Writes its lines to stdout (the caller sends
# them to arms.log) and its pid to arms.pid.
set -u
cd "$(dirname "$0")" || exit 1
echo $$ > arms.pid
SHA=249a61be54088b2e7d4736a66a225c4a19a07221e425571081a1138db40ddc4b
LIMIT=5100
CEIL=4
: "${T22_RUSTC:?}" "${T22_COMMIT:?}" "${T22_BUILT:?}"
export T22_RUSTC T22_COMMIT T22_BUILT
log() { echo "arms: $*"; }
steal() { awk '/^cpu / { print $9 }' /proc/stat; }
load1() { cut -d' ' -f1 /proc/loadavg; }
over() { awk -v l="$(load1)" -v c="$CEIL" 'BEGIN { exit !(l > c) }'; }
command -v timeout >/dev/null 2>&1 || { log "stop: no timeout command here"; log "over"; exit 1; }
f="results/diagnose-linux-2026-12-08-arms-1.txt"
[ ! -e "$f" ] || { log "stop: $f exists already"; log "over"; exit 1; }
[ "$(sha256sum target/release/timing | cut -d' ' -f1)" = "$SHA" ] || { log "stop: the program's hash differs"; log "over"; exit 1; }
log "begin at $(date -u '+%Y-%m-%d %H:%M:%S') UTC, limit $LIMIT s"
w=0
while over; do
  [ "$w" -lt 1800 ] || { log "stop: load above $CEIL for 30 minutes, no run"; log "over"; exit 1; }
  sleep 30; w=$((w + 30))
done
t0=$(date +%s); s0=$(steal)
log "start $f at $(date -u +%H:%M:%S) UTC, load $(load1), waited $w s for load"
timeout "$LIMIT" bash ./diagnose-timing.sh "$f" arms 10000000
rc=$?
t1=$(date +%s); s1=$(steal)
log "end $f rc=$rc at $(date -u +%H:%M:%S) UTC, load $(load1), wall $((t1 - t0)) s, steal ticks $((s1 - s0))"
[ "$rc" != 124 ] || log "ended by force at $LIMIT s: the file is void"
log "over"
