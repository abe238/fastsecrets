#!/bin/bash
# series.sh - the Linux series of crates/assurance/results/LINUX.md. Runs on the server,
# from the temporary folder that holds the program and the two record scripts.
# Needs in the environment: SMOKE_SECS (time the smoke run used), T22_RUSTC, T22_COMMIT,
# T22_BUILT (for the record scripts). Writes its lines to stdout (the caller sends them to
# series.log) and its pid to series.pid.
set -u
cd "$(dirname "$0")" || exit 1
echo $$ > series.pid
SHA=249a61be54088b2e7d4736a66a225c4a19a07221e425571081a1138db40ddc4b
BUDGET=7200
CEIL=4
EST_1M=400
EST_10M=3930
EST_ARMS=4990
used="${SMOKE_SECS:?}"
: "${T22_RUSTC:?}" "${T22_COMMIT:?}" "${T22_BUILT:?}"
export T22_RUSTC T22_COMMIT T22_BUILT
command -v timeout >/dev/null 2>&1 || { echo "series: stop: no timeout command here"; exit 1; }

log() { echo "series: $*"; }
steal() { awk '/^cpu / { print $9 }' /proc/stat; }
load1() { cut -d' ' -f1 /proc/loadavg; }
over() { awk -v l="$(load1)" -v c="$CEIL" 'BEGIN { exit !(l > c) }'; }

# run_one KIND FILE ESTIMATE ARGS... - one run. Returns the record script's exit code, or
# 90 file exists, 91 program differs, 92 not enough of the two hours left, 93 load.
run_one() {
  local kind="$1" f="results/$2" est="$3"; shift 3
  [ ! -e "$f" ] || { log "stop: $f exists already"; return 90; }
  [ "$(sha256sum target/release/timing | cut -d' ' -f1)" = "$SHA" ] || { log "stop: the program's hash differs"; return 91; }
  local left=$((BUDGET - used))
  [ $((est * 115 / 100)) -le "$left" ] || { log "budget: $left s left, $f needs about $est s: not started"; return 92; }
  local w=0
  while over; do
    [ "$w" -lt 1800 ] || { log "stop: load above $CEIL for 30 minutes before $f"; return 93; }
    sleep 30; w=$((w + 30))
  done
  local t0 s0 rc t1 s1
  t0=$(date +%s); s0=$(steal)
  log "start $f at $(date -u +%H:%M:%S) UTC, load $(load1), waited $w s for load, $left s of the two hours left"
  if [ "$kind" = rec ]; then
    timeout "$left" bash ./record-timing.sh "$f" "$@"
  else
    timeout "$left" bash ./diagnose-timing.sh "$f" "$@"
  fi
  rc=$?
  t1=$(date +%s); s1=$(steal)
  used=$((used + t1 - t0))
  log "end $f rc=$rc at $(date -u +%H:%M:%S) UTC, load $(load1), wall $((t1 - t0)) s, steal ticks $((s1 - s0)), used $used of $BUDGET s"
  return "$rc"
}

# After a recorded run: 0 go on, 1 at or above the threshold, anything else stops it all.
control_ok() { grep -q '^control exit: 0$' "results/$1"; }

log "begin at $(date -u '+%Y-%m-%d %H:%M:%S') UTC, $used s used by the smoke run"
failed=0
for i in 1 2 3 4 5; do
  f="timing-linux-2026-12-07-$i.txt"
  run_one rec "$f" "$EST_1M" 1000000; rc=$?
  case "$rc" in
    0|1) control_ok "$f" || { log "stop: the control in $f did not see its leak"; log "stopped"; exit 1; } ;;
  esac
  case "$rc" in
    0) ;;
    1) failed=1; log "$f is at or above the threshold: no further recorded run"; break ;;
    *) log "stopped at $f (rc=$rc)"; exit 1 ;;
  esac
done
if [ "$failed" = 0 ]; then
  f="timing-linux-2026-12-07-10m.txt"
  run_one rec "$f" "$EST_10M" 10000000; rc=$?
  case "$rc" in
    0|1) control_ok "$f" || { log "stop: the control in $f did not see its leak"; log "stopped"; exit 1; } ;;
  esac
  case "$rc" in
    0) ;;
    1) failed=1; log "$f is at or above the threshold" ;;
    *) log "stopped at $f (rc=$rc)"; exit 1 ;;
  esac
fi
f="diagnose-linux-2026-12-07-arms-1.txt"
run_one diag "$f" "$EST_ARMS" arms 10000000; rc=$?
case "$rc" in
  0) log "arms run made" ;;
  92) log "arms run not made: it waits for more time" ;;
  *) log "arms run ended with rc=$rc" ;;
esac
log "recorded runs: $([ "$failed" = 0 ] && echo "none at or above the threshold" || echo "one at or above the threshold")"
log "complete"
