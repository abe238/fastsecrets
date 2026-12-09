#!/bin/bash
# T1, the updater leg: the released 0.6.0 `fastsecrets-update --check`, unchanged, with a
# stand-in curl that plays GitHub's answer to "which release is latest".
# Usage: t1-updater-leg.sh WORKDIR SB
set -u
W="$1"; SB="$2"
UPD="$W/updater/prefix/libexec/fastsecrets/fastsecrets-update"
export SHIM_LOG="$W/updater/shim.log"; : > "$SHIM_LOG"
run() { # label, redirect
  export SHIM_REDIRECT="$2"
  out="$(SB_TASK=t1-updater "$SB" env PATH="$W/updater/shim:/usr/bin:/bin" SHIM_LOG="$SHIM_LOG" SHIM_REDIRECT="$SHIM_REDIRECT" bash "$UPD" --check 2>&1)"; rc=$?
  printf '%s\n  GitHub answers: %s\n  exit %s\n  %s\n\n' "$1" "${2:-nothing}" "$rc" "$(printf '%s' "$out" | tr '\n' '|')"
}
echo "updater under test: version $(cat "$W/updater/prefix/libexec/fastsecrets/VERSION")"
echo
run "1. latest is 0.6.0 itself"                 "https://github.com/abe238/fastsecrets/releases/tag/v0.6.0"
run "2. latest is the full release 1.0.0"       "https://github.com/abe238/fastsecrets/releases/tag/v1.0.0"
run "3. latest is a candidate (if GitHub ever served one)" "https://github.com/abe238/fastsecrets/releases/tag/v1.0.0-rc.1"
run "4. latest is an older release"             "https://github.com/abe238/fastsecrets/releases/tag/v0.5.0"
run "5. no redirect at all"                     ""
echo "calls the stand-in saw:"; sed 's/^/  /' "$SHIM_LOG"
