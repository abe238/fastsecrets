#!/bin/bash
# tests/bash/run-all.sh - run every bash test file.
#
# SANDBOX ONLY: this runner never reads, hashes or snapshots the real store, key, state
# dir, keychain or clipboard. Each test builds its own throwaway HOME, store, key and
# state dir (tests/bash/lib.sh), and the commands that could reach the login session,
# the keychain or the clipboard are stubbed out on PATH there. The one thing compared
# before and after is this checkout's own git status: a test must not write into it.
set -uo pipefail
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
TESTS="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$TESTS/../.." && pwd)"

command -v age >/dev/null 2>&1 || { echo "run-all: age is not installed; the bash tests need it" >&2; exit 1; }

checkout() { git -C "$REPO" status --porcelain 2>/dev/null | shasum | cut -c1-12; }
before="$(checkout)"

failed=""; total=0
for t in "$TESTS"/test-*.sh; do
  total=$((total+1))
  /bin/bash "$t" || failed="$failed $(basename "$t")"
done

echo
if [ "$before" = "$(checkout)" ]; then
  echo "checkout: untouched"
else
  echo "THE CHECKOUT CHANGED DURING THE RUN: git -C $REPO status"
  failed="$failed checkout"
fi

if [ -z "$failed" ]; then
  echo "ALL $total TEST FILES PASSED on $(uname -s) $(uname -m), bash $BASH_VERSION, $(age --version 2>/dev/null)"
else
  echo "FAILED:$failed"
  exit 1
fi
