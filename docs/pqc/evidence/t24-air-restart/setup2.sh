#!/bin/bash
# T24 restart case on the Air (owner-approved only), on the current build (helper on by
# default). Usage: setup2.sh default|ondemand. Copies that t16b prefix's binary and chip
# helper (built at cfd475f), u19tool and read3.sh into ~/fs-t24-air on the Air (a folder in
# its home, so it survives the restart; /tmp would not), makes ONE throwaway chip key there
# (chip key #10 of the count), and reads once off and twice on over SSH. Nothing is
# installed; cleanup2.sh removes it all.
set -u
case "${1:-}" in default|ondemand) kind="$1" ;; *) echo "usage: $0 default|ondemand" >&2; exit 2 ;; esac
B=<scratch>; A=$B/t24air; L=$A/air.log
P=$B/t16b/$kind; T=$B/atmac/u19tool/target/release/u19tool
S="ssh -o BatchMode=yes -o ConnectTimeout=8 air"
log() { echo "$(date -u +%H:%M:%S) $*" | tee -a "$L"; }
[ -x "$P/bin/fastsecrets" ] && [ -x "$P/libexec/fastsecrets/0.6.0/_fastsecrets-chip" ] && [ -x "$T" ] || { log "STOP: kit file missing"; exit 1; }
$S 'test ! -e "$HOME/fs-t24-air"' || { log "STOP: ~/fs-t24-air already exists on the Air"; exit 1; }
$S 'mkdir -m 700 "$HOME/fs-t24-air" "$HOME/fs-t24-air/kit"' || { log "STOP: mkdir failed"; exit 1; }
scp -q -o BatchMode=yes "$P/bin/fastsecrets" "$P/libexec/fastsecrets/0.6.0/_fastsecrets-chip" "$T" "$A/read3.sh" air:fs-t24-air/kit/ || { log "STOP: copy failed"; exit 1; }
log "copied; $kind build, $(sed -n 's/^commit: //p' "$P/build-info.txt"); $(sed -n 's/^features: //p' "$P/build-info.txt")"
$S 'cd "$HOME/fs-t24-air" && kit/u19tool make "$HOME/fs-t24-air/run" kit/_fastsecrets-chip kit/fastsecrets 0.6.0 && mkdir -m 700 run/state-on' >> "$L" 2>&1 \
  || { log "STOP: key make failed (see above)"; exit 1; }
log "chip key made on the Air (throwaway #10)"
$S 'k="$HOME/fs-t24-air/kit/read3.sh"; r="$HOME/fs-t24-air/run"; /bin/bash "$k" "$r" ssh off /dev/stdout; /bin/bash "$k" "$r" ssh on /dev/stdout; /bin/bash "$k" "$r" ssh on /dev/stdout; echo "boot $(sysctl -n kern.boottime | sed "s/.*sec = \([0-9]*\).*/\1/")"' >> "$L" 2>&1
tail -4 "$L"
log "setup done"
