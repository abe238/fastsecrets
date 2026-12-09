#!/bin/bash
# One cold read with the throwaway chip key, one line to LOG. Never prints the value.
# For a build with the helper on by default (chipA, cfd475f and later).
# Usage: read3.sh DIR CALLER MODE LOG. MODE off: a fresh state folder per read holding the
# off marker chip-helper.off (a helper per read, none stays running). MODE on: the state
# folder DIR/state-on, no off marker, so the read asks the helper that stays running
# (plan 5.9) first and starts it when none runs.
set -u
dir="$1"; caller_label="$2"; mode="$3"; log="$4"
cf=no; [ -n "${__CF_USER_TEXT_ENCODING+x}" ] && cf=yes
locked=no
if /usr/sbin/ioreg -n Root -d1 -a 2>/dev/null | /usr/bin/grep -A1 CGSSessionScreenIsLocked | /usr/bin/grep -q '<true/>'; then locked=yes; fi
tmp="$dir/tmp.$caller_label.$mode.$$.$RANDOM"
if [ "$mode" = on ]; then
  st="$dir/state-on"
  [ -e "$st/chip-helper.off" ] && { echo "$(/bin/date -u +%H:%M:%S) $caller_label on STOP: state-on holds the off marker" >> "$log"; exit 1; }
else
  st="$tmp.state"
  /bin/mkdir -m 700 "$st" && (umask 077; : > "$st/chip-helper.off") \
    || { echo "$(/bin/date -u +%H:%M:%S) $caller_label off STOP: cannot write the off marker" >> "$log"; exit 1; }
fi
ms() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.0f", time*1000'; }
fb_before="$(/bin/cat "$st/last-fallback" 2>/dev/null | /usr/bin/tr '\n' ' ' | /usr/bin/cut -c1-160)"
t0=$(ms)
v="$(/usr/bin/env -i HOME="$dir/home" FASTSECRETS_DIR="$dir/home/.fastsecrets/store" FASTSECRETS_KEY="$dir/key.txt" \
  FASTSECRETS_STATE_DIR="$st" FASTSECRETS_TRACE=1 PATH=/usr/bin:/bin "$dir/bin/fastsecrets" get CHIP_DUMMY 2>"$tmp.err")"; rc=$?
t1=$(ms)
ok=no; [ "$v" = "u19-made-up-value" ] && ok=yes
unset v
served=no; /usr/bin/grep -q 'served: read' "$tmp.err" && served=yes
started=no; /usr/bin/grep -q 'chip helper start' "$tmp.err" && started=yes
fb_after="$(/bin/cat "$st/last-fallback" 2>/dev/null | /usr/bin/tr '\n' ' ' | /usr/bin/cut -c1-160)"
fb=""; [ "$fb_after" != "$fb_before" ] && fb=" new-last-fallback=[$fb_after]"
helpers="$(/usr/bin/pgrep -f "serve $dir/state-on" 2>/dev/null | /usr/bin/tr '\n' ',' )"
stray="$(/usr/bin/pgrep -f "serve $dir/tmp\." 2>/dev/null | /usr/bin/tr '\n' ',' )"
err="$(/usr/bin/grep -v '^fastsecrets trace\|^trace\|ms ' "$tmp.err" | /usr/bin/tr '\n' ' ' | /usr/bin/cut -c1-200)"
caller="$(/bin/ps -o comm= -p "$PPID" 2>/dev/null)"
echo "$(/bin/date -u +%H:%M:%S) $caller_label $mode rc=$rc ok=$ok ms=$((t1 - t0)) served=$served per-read-start=$started locked=$locked cf=$cf helpers=[${helpers%,}] stray=[${stray%,}] caller=${caller##*/}$fb err=[$err]" >> "$log"
/bin/rm -rf "$tmp.state" "$tmp.err"
