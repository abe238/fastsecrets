#!/bin/bash
# One cold read with the throwaway chip key, one line to LOG. Never prints the value.
# Usage: read.sh DIR LABEL LOG
set -u
dir="$1"; label="$2"; log="$3"
cf=no; [ -n "${__CF_USER_TEXT_ENCODING+x}" ] && cf=yes
locked=no
if /usr/sbin/ioreg -n Root -d1 -a 2>/dev/null | /usr/bin/grep -A1 CGSSessionScreenIsLocked | /usr/bin/grep -q '<true/>'; then locked=yes; fi
st="$dir/state.$label.$$.$RANDOM"
ms() { /usr/bin/perl -MTime::HiRes=time -e 'printf "%.0f", time*1000'; }
t0=$(ms)
v="$(/usr/bin/env -i HOME="$dir/home" FASTSECRETS_DIR="$dir/home/.fastsecrets/store" FASTSECRETS_KEY="$dir/key.txt" \
  FASTSECRETS_STATE_DIR="$st" PATH=/usr/bin:/bin "$dir/bin/fastsecrets" get CHIP_DUMMY 2>"$st.err")"; rc=$?
t1=$(ms)
ok=no; [ "$v" = "u19-made-up-value" ] && ok=yes
unset v
err="$(/usr/bin/tr '\n' ' ' < "$st.err" | /usr/bin/cut -c1-240)"
caller="$(/bin/ps -o comm= -p "$PPID" 2>/dev/null)"
echo "$(/bin/date -u +%H:%M:%S) $label rc=$rc ok=$ok ms=$((t1 - t0)) locked=$locked cf=$cf caller=${caller##*/} err=[$err]" >> "$log"
/bin/rm -rf "$st" "$st.err"
