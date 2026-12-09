#!/bin/bash
# T16 on the release candidate's code (integration after fix round 1 and option A): owner's
# grant C, throwaway chip keys, memory only. This run: 1 key request (2 Secure Enclave
# keys), chip key #11 of the count. The prefixes are built with rustc 1.100.1, the stable
# release.yml builds with (RUSTUP_TOOLCHAIN). Usage: run.sh build | run.sh measure.
set -u
B=<scratch>
T=$B/t16c
W=~/Developer/Github/fastsecrets.claude-pqc-1.0-integration
cd "$W" || exit 2
phase="${1:-}"; case "$phase" in build|measure) ;; *) echo "usage: $0 build|measure"; exit 2 ;; esac
[ -e "$T/out" ] && { echo "out exists already"; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo "tree not clean"; exit 2; }
if [ "$phase" = build ]; then git rev-parse HEAD > "$T/head.txt"; else bad="$(git diff --name-only "$(cat "$T/head.txt")" HEAD | grep -v -E '^(README\.md|docs/)' || true)"; [ -z "$bad" ] || { echo "code moved since the build: $bad"; exit 2; }; git rev-parse HEAD > "$T/head-measure.txt"; fi
log() { echo "$(date -u +%H:%M:%S) $*" >> "$T/run-steps.log"; }
snap() { { pgrep -fl '_fastsecrets-chip serve' ; ls -d /tmp/fst16.* 2>/dev/null; } > "$T/left-$1.txt" 2>&1; }
if [ "$phase" = build ]; then
log "build default prefix (rustc 1.100.1)"
RUSTUP_TOOLCHAIN=1.100.1 SB_TASK=t16c $B/sb tests/harness/speed-prefix.sh "$T/default" > "$T/default-build.log" 2>&1 || { log "default prefix FAILED"; exit 1; }
log "build on-demand prefix (rustc 1.100.1)"
RUSTUP_TOOLCHAIN=1.100.1 SB_TASK=t16c $B/sb tests/harness/speed-prefix.sh "$T/ondemand" --no-default-features > "$T/ondemand-build.log" 2>&1 || { log "on-demand prefix FAILED"; exit 1; }
log "prefixes built"; exit 0
fi
snap before
export FASTSECRETS_SPEED_PREFIX_DEFAULT="$T/default"
export FASTSECRETS_SPEED_PREFIX_ONDEMAND="$T/ondemand"
export FASTSECRETS_SPEED_BASELINE="$B/t16real/0.6.0/fastsecrets-aarch64-apple-darwin/bin/fastsecrets"
export FASTSECRETS_SPEED_OUT="$T/out"
export CARGO_TARGET_DIR="$W/target/t16-real"
log "precompile chip_speed"
SB_TASK=t16c $B/sb cargo test --locked --test chip_speed --no-run > "$T/precompile.log" 2>&1 || { log "precompile FAILED"; exit 1; }
log "measure (real chip)"
FASTSECRETS_SPEED_REAL_CHIP=the-owner-said-yes SB_TASK=t16c $B/sb \
  /usr/bin/caffeinate -i cargo test --locked --test chip_speed -- --ignored --nocapture > "$T/run.log" 2>&1
rc=$?
log "measure rc=$rc"
snap after
cmp -s "$T/left-before.txt" "$T/left-after.txt" && log "helpers and fst16 folders: same as before" || log "helpers and fst16 folders: CHANGED"
[ -z "$(git status --porcelain)" ] && log "tree: clean" || log "tree: CHANGED"
log DONE
exit $rc
