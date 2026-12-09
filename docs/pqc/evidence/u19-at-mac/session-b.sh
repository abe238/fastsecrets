#!/bin/bash
# The U19 session, option B (after-first-unlock class, scratch helper variant): make one throwaway chip key, read from a launchd job, over SSH and
# directly, then sample a read every 5 s (a launchd read every 30 s) for at most MINUTES,
# recording lock state and wall-clock gaps (sleep). Removes the key, the job and the folder
# at the end, whatever happens. Usage: session.sh MINUTES
set -u
A=<scratch>
W=<worktree>
mins="$1"
D="$A/run-afu.$$"; L="$A/session-afu.log"; label="local.fastsecrets-u19.$$"; uid=$(id -u)
cleanup() {
  /bin/launchctl bootout "gui/$uid/$label" >/dev/null 2>&1
  /bin/rm -rf "$D"
  if [ -e "$D" ]; then echo "CLEANUP: $D STILL THERE" >> "$L"; else echo "$(/bin/date -u +%H:%M:%S) cleanup: key file, job and folder removed" >> "$L"; fi
  if /bin/launchctl print "gui/$uid/$label" >/dev/null 2>&1; then echo "CLEANUP: JOB STILL LOADED" >> "$L"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
: > "$L"
echo "$(/bin/date -u +%H:%M:%S) start, pid $$, head $(cat "$A/head.txt" | cut -c1-7)" >> "$L"
"$A/u19tool/target/release/u19tool" make "$D" "$A/afu/_fastsecrets-chip-afu" "$W/target/release/fastsecrets" 0.6.0 2>> "$L" || { echo "make failed" >> "$L"; exit 1; }
cat > "$D/job.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>/bin/bash</string><string>$A/read.sh</string><string>$D</string><string>launchd</string><string>$L</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
PL
/bin/launchctl bootstrap "gui/$uid" "$D/job.plist" 2>> "$L" || echo "launchd bootstrap failed" >> "$L"
/usr/bin/ssh -o BatchMode=yes -o ConnectTimeout=5 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR 127.0.0.1 \
  /bin/bash "$A/read.sh" "$D" ssh "$L" 2>> "$L" || echo "ssh read: ssh failed" >> "$L"
"$A/read.sh" "$D" direct "$L"
end=$(( $(/bin/date +%s) + mins * 60 )); last=$(/bin/date +%s); i=0
while [ "$(/bin/date +%s)" -lt "$end" ]; do
  [ -e "$A/stop" ] && { echo "$(/bin/date -u +%H:%M:%S) stop file seen" >> "$L"; break; }
  now=$(/bin/date +%s); gap=$(( now - last )); last=$now
  [ "$gap" -gt 15 ] && echo "$(/bin/date -u +%H:%M:%S) GAP ${gap}s (the Mac was probably asleep)" >> "$L"
  "$A/read.sh" "$D" loop "$L"
  i=$(( i + 1 ))
  if [ $(( i % 6 )) = 0 ] || [ "$gap" -gt 15 ]; then /bin/launchctl kickstart "gui/$uid/$label" 2>> "$L"; /usr/bin/ssh -o BatchMode=yes -o ConnectTimeout=5 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR 127.0.0.1 /bin/bash "$A/read.sh" "$D" ssh "$L" 2>> "$L" || echo "ssh read: ssh failed" >> "$L"; fi
  /bin/sleep 5
done
echo "$(/bin/date -u +%H:%M:%S) sampling ended after $i reads" >> "$L"
