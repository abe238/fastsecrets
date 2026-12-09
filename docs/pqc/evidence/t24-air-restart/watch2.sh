#!/bin/bash
# watch2.sh MINUTES: every 10 s, try a read pair (off, then on) on the Air over SSH with
# read3.sh and log the result or the SSH error, with the Air's boot time (a new boot time =
# the restart happened) and the console user (root or nobody at the login window). Stops at
# MINUTES or the stop file. Logs results only, never a value.
set -u
B=<scratch>; A=$B/t24air; L=$A/watch.log
end=$(( $(date +%s) + $1 * 60 ))
: >> "$L"
while [ "$(date +%s)" -lt "$end" ]; do
  [ -e "$A/stop" ] && { echo "$(date -u +%H:%M:%S) stop file seen" >> "$L"; break; }
  out="$(ssh -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 air \
    'k="$HOME/fs-t24-air/kit/read3.sh"; r="$HOME/fs-t24-air/run"; /bin/bash "$k" "$r" ssh off /dev/stdout; /bin/bash "$k" "$r" ssh on /dev/stdout; echo "boot $(sysctl -n kern.boottime | sed "s/^{ sec = \([0-9]*\).*/\1/") console=$(stat -f %Su /dev/console)"' 2>&1)"; rc=$?
  if [ $rc -eq 0 ]; then printf '%s\n' "$out" | sed "s/^/$(date -u +%H:%M:%S) air: /" >> "$L"
  else echo "$(date -u +%H:%M:%S) ssh rc=$rc: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-160)" >> "$L"; fi
  sleep 10
done
echo "$(date -u +%H:%M:%S) watch ended" >> "$L"
[ "$(date +%s)" -ge "$end" ] && { echo "$(date -u +%H:%M:%S) watch hit its $1-minute limit" >> "$L"; exit 3; }
exit 0
