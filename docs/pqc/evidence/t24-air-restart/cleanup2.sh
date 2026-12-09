#!/bin/bash
# Ends every test helper of the Air kit (state-on and any stray per-read one) and removes
# ~/fs-t24-air (key file included), then checks.
set -u
B=<scratch>; A=$B/t24air; L=$A/air.log
ssh -o BatchMode=yes -o ConnectTimeout=8 air '
  d="$HOME/fs-t24-air"
  for p in $(pgrep -f "serve $d/"); do kill -TERM "$p"; done
  for i in 1 2 3 4 5 6 7 8 9 10; do [ -z "$(pgrep -f "serve $d/")" ] && break; sleep 0.5; done
  for p in $(pgrep -f "serve $d/"); do echo "helper $p did not end on TERM, KILL"; kill -KILL "$p"; done
  rm -rf "$d"
  [ -e "$d" ] && echo "CLEANUP: FOLDER STILL THERE" || echo "cleanup: folder and key file removed"
  [ -n "$(pgrep -f "serve $d/")" ] && echo "CLEANUP: A HELPER IS STILL RUNNING" || echo "cleanup: no helper running"' 2>&1 | sed "s/^/$(date -u +%H:%M:%S) /" >> "$L"
tail -3 "$L"
