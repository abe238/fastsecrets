#!/bin/bash
# T16 rerun (plan T16) on the integration head after W6, chipA (helper on by default), W7
# and the W8 work: owner's grant C, throwaway chip keys, memory only. This run: 1 key
# request (2 Secure Enclave keys), chip key #9 of the count. Through sb; caffeinate keeps
# the Mac awake. Builds both prefixes from the clean tree first, then the measurement.
set -u
B=<scratch>
T=$B/t16b
W=<integration worktree>
cd "$W" || exit 2
[ -e "$T/out" ] && { echo "out exists already"; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo "tree not clean"; exit 2; }
git rev-parse HEAD > "$T/head.txt"
log() { echo "$(date -u +%H:%M:%S) $*" >> "$T/run-steps.log"; }
snap() { { pgrep -fl '_fastsecrets-chip serve' ; ls -d /tmp/fst16.* 2>/dev/null; } > "$T/left-$1.txt" 2>&1; }
snap before
log "build default prefix"
SB_TASK=t16b $B/sb tests/harness/speed-prefix.sh "$T/default" > "$T/default-build.log" 2>&1 || { log "default prefix FAILED"; exit 1; }
log "build on-demand prefix"
SB_TASK=t16b $B/sb tests/harness/speed-prefix.sh "$T/ondemand" --no-default-features > "$T/ondemand-build.log" 2>&1 || { log "on-demand prefix FAILED"; exit 1; }
export FASTSECRETS_SPEED_PREFIX_DEFAULT="$T/default"
export FASTSECRETS_SPEED_PREFIX_ONDEMAND="$T/ondemand"
export FASTSECRETS_SPEED_BASELINE="$B/t16real/0.6.0/fastsecrets-aarch64-apple-darwin/bin/fastsecrets"
export FASTSECRETS_SPEED_OUT="$T/out"
export CARGO_TARGET_DIR="$W/target/t16-real"
log "precompile chip_speed"
SB_TASK=t16b $B/sb cargo test --locked --test chip_speed --no-run > "$T/precompile.log" 2>&1 || { log "precompile FAILED"; exit 1; }
log "measure (real chip)"
FASTSECRETS_SPEED_REAL_CHIP=the-owner-said-yes SB_TASK=t16b $B/sb \
  /usr/bin/caffeinate -i cargo test --locked --test chip_speed -- --ignored --nocapture > "$T/run.log" 2>&1
rc=$?
log "measure rc=$rc"
snap after
cmp -s "$T/left-before.txt" "$T/left-after.txt" && log "helpers and fst16 folders: same as before" || log "helpers and fst16 folders: CHANGED"
[ -z "$(git status --porcelain)" ] && log "tree: clean" || log "tree: CHANGED"
log DONE
exit $rc
