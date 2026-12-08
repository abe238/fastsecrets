#!/bin/bash
# Continuation of session.sh with the SAME throwaway chip key (copied from its folder
# before that run removed it): no key is made here. T24 at the M5 (plan T24, U18, U19), with the owner at the Mac. Makes one throwaway chip
# key (u19tool, the real helper; key file mode 600 in a temp folder), then reads with the
# option of 5.9 off and on, from a shell, a temporary launchd job and SSH to this Mac:
# once at the start, then a shell read pair every 5 s and a launchd and SSH pair every
# 30 s and right after any gap (sleep), until the stop file or MINUTES. Logs results only,
# never a value. Ends the helper that stays running, removes the job, the key file and the
# folder at the end, whatever happens. Usage: session.sh MINUTES
set -u
A=<scratch>/t24
P=<scratch>/t16real/default
T=<scratch>/atmac/u19tool/target/release/u19tool
mins="$1"
D="$A/run2"; L="$A/session2.log"; label="local.fastsecrets-t24b.$$"; uid=$(id -u)
helpers() { /usr/bin/pgrep -f "serve $D/state-on" 2>/dev/null; }
cleanup() {
  /bin/launchctl bootout "gui/$uid/$label" >/dev/null 2>&1
  for p in $(helpers); do /bin/kill -TERM "$p" 2>/dev/null; done
  for i in 1 2 3 4 5 6 7 8 9 10; do [ -z "$(helpers)" ] && break; /bin/sleep 0.5; done
  for p in $(helpers); do echo "$(/bin/date -u +%H:%M:%S) cleanup: helper $p did not end on TERM, sent KILL" >> "$L"; /bin/kill -KILL "$p" 2>/dev/null; done
  /bin/rm -rf "$D"
  if [ -e "$D" ]; then echo "CLEANUP: $D STILL THERE" >> "$L"; else echo "$(/bin/date -u +%H:%M:%S) cleanup: helper ended, key file, job and folder removed" >> "$L"; fi
  [ -n "$(helpers)" ] && echo "CLEANUP: A HELPER IS STILL RUNNING" >> "$L"
  /bin/launchctl print "gui/$uid/$label" >/dev/null 2>&1 && echo "CLEANUP: JOB STILL LOADED" >> "$L"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
: > "$L"
echo "$(/bin/date -u +%H:%M:%S) start, pid $$, prefix $(/usr/bin/sed -n 's/^commit: //p' "$P/build-info.txt")" >> "$L"
[ -f "$D/key.txt" ] || { echo "no key file" >> "$L"; exit 1; }; echo "chip keys made: 0 (the key of session.sh)" >> "$L"
/bin/mkdir -m 700 "$D/state-on" && : > "$D/state-on/chip-helper.on"
pair() { "$A/read2.sh" "$D" "$1" off "$L"; "$A/read2.sh" "$D" "$1" on "$L"; }
cat > "$D/job.sh" <<JS
#!/bin/bash
"$A/read2.sh" "$D" launchd off "$L"; "$A/read2.sh" "$D" launchd on "$L"
JS
chmod 700 "$D/job.sh"
cat > "$D/job.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>/bin/bash</string><string>$D/job.sh</string></array>
</dict></plist>
PL
ssh_pair() {
  /usr/bin/ssh -o BatchMode=yes -o ConnectTimeout=5 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR 127.0.0.1 \
    "/bin/bash $A/read2.sh $D ssh off $L; /bin/bash $A/read2.sh $D ssh on $L" 2>> "$L" || echo "$(/bin/date -u +%H:%M:%S) ssh read: ssh failed" >> "$L"
}
others() { /bin/launchctl kickstart "gui/$uid/$label" 2>> "$L"; ssh_pair; }
# The first "on" read starts the helper from this shell; then the job and SSH.
pair shell
/bin/launchctl bootstrap "gui/$uid" "$D/job.plist" 2>> "$L" || echo "launchd bootstrap failed" >> "$L"
others
end=$(( $(/bin/date +%s) + mins * 60 )); last=$(/bin/date +%s); i=0
while [ "$(/bin/date +%s)" -lt "$end" ]; do
  [ -e "$A/stop" ] && { echo "$(/bin/date -u +%H:%M:%S) stop file seen" >> "$L"; break; }
  now=$(/bin/date +%s); gap=$(( now - last )); last=$now
  [ "$gap" -gt 15 ] && echo "$(/bin/date -u +%H:%M:%S) GAP ${gap}s (the Mac was probably asleep)" >> "$L"
  pair shell
  i=$(( i + 1 ))
  if [ $(( i % 6 )) = 0 ] || [ "$gap" -gt 15 ]; then others; fi
  /bin/sleep 5
done
echo "$(/bin/date -u +%H:%M:%S) sampling ended after $i loops" >> "$L"
