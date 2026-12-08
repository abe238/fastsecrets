#!/bin/sh
# scripts/check-package.sh TARBALL TARGET [EXPECT] - check a tarball from scripts/package.sh.
#
# Used by both workflows (release.yml before the GitHub release, ci.yml on every push), so
# the release and CI check the same things. Fails on any miss:
#   - one folder, fastsecrets-TARGET/, with bin/fastsecrets (mode 755) and exactly one
#     version folder libexec/fastsecrets/<v>/, whose VERSION file says <v>, and <v> is this
#     checkout's libexec/fastsecrets/VERSION;
#   - a Mac target: the chip helper in that folder, mode 755, accepted by `codesign -v`,
#     holding arm64 and x86_64, each half with a minimum system of 14.0, and not the
#     test-keys build (scripts/build-chip-helper.sh --test-keys);
#   - a Linux target: no chip helper anywhere in the tarball;
#   - where this machine runs the target's binaries: `bin/fastsecrets version` prints
#     "fastsecrets <v>", and for a Mac target `bin/fastsecrets _chip` exits 0 with one line
#     that starts with EXPECT. `_chip` only asks the helper; it makes no key.
#
# EXPECT is one of: yes | no: no Secure Enclave | no: macOS older than 26. It is required
# for a Mac target and refused for a Linux one.
#
# Whether the binary is run is decided by the machine (uname), never by trying it: a crash
# on a machine that should run it must fail, not read as "could not run here". A Mac
# target on another machine fails (its _chip answer is the point of the check); a Linux
# target on another machine prints SKIPPED for the run checks and checks the files only.
#
# The binary runs with a cleared environment, a temporary HOME and PATH=/usr/bin:/bin, so
# no real store, key or setting on this machine is ever read.
set -eu
usage() { echo "usage: $0 TARBALL TARGET [EXPECT]" >&2; exit 2; }
[ $# -eq 2 ] || [ $# -eq 3 ] || usage
tarball="$1"; target="$2"; expect="${3:-}"
here="$(cd "$(dirname "$0")/.." && pwd)"
fail() { echo "check-package: $target: $*" >&2; exit 1; }
ok() { echo "check-package: $target: ok: $*"; }

case "$target" in
  aarch64-apple-darwin|x86_64-apple-darwin) mac=1 ;;
  aarch64-unknown-linux-musl|x86_64-unknown-linux-musl) mac=0 ;;
  *) fail "unknown target" ;;
esac
if [ "$mac" = 1 ]; then
  case "$expect" in
    "yes"|"no: no Secure Enclave"|"no: macOS older than 26") ;;
    "") echo "check-package: EXPECT is required for a Mac target" >&2; usage ;;
    *) echo "check-package: EXPECT must be one of: yes | no: no Secure Enclave | no: macOS older than 26" >&2; usage ;;
  esac
else
  [ -z "$expect" ] || { echo "check-package: a Linux target takes no EXPECT (it has no chip helper)" >&2; usage; }
fi
[ -f "$tarball" ] || fail "no tarball at $tarball"
version="$(cat "$here/libexec/fastsecrets/VERSION")"

work="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-check.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# The listing with modes: an unpacked file's mode depends on this machine's umask.
tar -tvzf "$tarball" > "$work/listing" || fail "cannot list $tarball"
mkdir "$work/x"
tar -xzf "$tarball" -C "$work/x" || fail "cannot unpack $tarball"
top="$(ls -A "$work/x")"
[ "$top" = "fastsecrets-$target" ] || fail "the tarball's top folder is '$top', not fastsecrets-$target"
d="$work/x/fastsecrets-$target"
bin="$d/bin/fastsecrets"

# Mode of one member, from the listing (first field of its line).
mode_of() {
  awk -v p="$1" '{ n = $NF; sub(/^\.\//, "", n); if (n == p) { print $1; exit } }' "$work/listing"
}
[ -f "$bin" ] || fail "no bin/fastsecrets"
[ "$(mode_of "fastsecrets-$target/bin/fastsecrets")" = "-rwxr-xr-x" ] || fail "bin/fastsecrets is not mode 755"

# Exactly one version folder, named by its own VERSION, and it is this checkout's version.
n=0
for v in "$d"/libexec/fastsecrets/*; do
  [ -d "$v" ] || fail "libexec/fastsecrets holds a file outside a version folder: $(basename "$v")"
  n=$((n + 1)); vdir="$v"
done
[ "$n" -eq 1 ] || fail "libexec/fastsecrets holds $n version folders, not 1"
[ -f "$vdir/VERSION" ] || fail "no VERSION in $(basename "$vdir")"
[ "$(cat "$vdir/VERSION")" = "$(basename "$vdir")" ] || fail "the folder $(basename "$vdir") holds VERSION $(cat "$vdir/VERSION")"
[ "$(basename "$vdir")" = "$version" ] || fail "the tarball's version is $(basename "$vdir"), this checkout's is $version"
ok "layout, version folder $version"

if [ "$mac" = 1 ]; then
  h="$vdir/_fastsecrets-chip"
  [ -f "$h" ] || fail "no chip helper at libexec/fastsecrets/$version/_fastsecrets-chip"
  [ "$(mode_of "fastsecrets-$target/libexec/fastsecrets/$version/_fastsecrets-chip")" = "-rwxr-xr-x" ] \
    || fail "the chip helper is not mode 755"
  # A missing tool is a failure, never a skip: these checks are what the Mac tarballs need.
  for t in codesign lipo otool; do
    command -v "$t" >/dev/null 2>&1 || fail "$t is not on this machine: the helper cannot be checked here"
  done
  codesign -v "$h" 2>"$work/codesign" || { cat "$work/codesign" >&2; fail "codesign -v refuses the chip helper"; }
  archs="$(lipo -archs "$h")" || fail "lipo cannot read the chip helper"
  for a in arm64 x86_64; do
    case " $archs " in *" $a "*) ;; *) fail "the chip helper holds '$archs', not $a" ;; esac
    # Each half asked by name: otool prints one half only when asked without -arch.
    minos="$(otool -arch "$a" -l "$h" | awk '$1 == "minos" { print $2; exit }')"
    [ "$minos" = "14.0" ] || fail "the $a half of the chip helper has minimum system '${minos:-none found}', not 14.0"
  done
  if grep -q -a -F "FASTSECRETS-CHIP-TEST-KEYS-BUILD" "$h"; then
    fail "the chip helper is the test-keys build"
  fi
  ok "chip helper: signed, $archs, minimum system 14.0 for both, not the test-keys build"
else
  if grep -q -F "_fastsecrets-chip" "$work/listing"; then
    fail "a Linux tarball holds a chip helper"
  fi
  ok "no chip helper"
fi

# Can this machine run the target's binaries? Decided by the machine, not by a try.
host="$(uname -s)-$(uname -m)"
case "$host" in
  Darwin-arm64) here_target=aarch64-apple-darwin ;;
  Darwin-x86_64) here_target=x86_64-apple-darwin ;;
  Linux-x86_64) here_target=x86_64-unknown-linux-musl ;;
  Linux-aarch64|Linux-arm64) here_target=aarch64-unknown-linux-musl ;;
  *) here_target="" ;;
esac
if [ "$here_target" != "$target" ]; then
  [ "$mac" = 0 ] || fail "this machine ($host) cannot run $target binaries, so the _chip answer cannot be checked here"
  echo "check-package: $target: SKIPPED: this machine ($host) does not run $target binaries; 'version' was not run"
  exit 0
fi

mkdir "$work/home"
run() { env -i HOME="$work/home" PATH=/usr/bin:/bin "$bin" "$@" </dev/null; }
rc=0
got="$(run version 2>"$work/err")" || rc=$?
[ "$rc" -eq 0 ] || { cat "$work/err" >&2; fail "bin/fastsecrets version exited $rc"; }
[ "$got" = "fastsecrets $version" ] || fail "bin/fastsecrets version printed '$got', not 'fastsecrets $version'"
ok "bin/fastsecrets version: $got"
if [ "$mac" = 1 ]; then
  rc=0
  answer="$(run _chip 2>"$work/err")" || rc=$?
  echo "check-package: $target: _chip answered: $answer (exit $rc)"
  [ "$rc" -eq 0 ] || { cat "$work/err" >&2; fail "bin/fastsecrets _chip exited $rc"; }
  [ "$(printf '%s\n' "$answer" | wc -l | tr -d ' ')" = 1 ] || fail "_chip printed more than one line"
  case "$answer" in
    "$expect"*) ok "_chip answer starts with '$expect'" ;;
    *) fail "_chip answered '$answer', expected '$expect'" ;;
  esac
fi
