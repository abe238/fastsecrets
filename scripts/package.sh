#!/bin/sh
# scripts/package.sh TARGET BINARY OUTDIR - make the release tarball for one target.
#
# OUTDIR/fastsecrets-TARGET.tar.gz holds one folder, fastsecrets-TARGET/, with:
#   bin/fastsecrets  libexec/fastsecrets/<version>/*  LICENSE-APACHE  NOTICE  README.md
# where <version> is the content of libexec/fastsecrets/VERSION, which equals the binary's
# version (a unit test checks). The same layout install.sh, the Homebrew formula and the
# binary's hand-off expect: <prefix>/bin next to <prefix>/libexec/fastsecrets/<version>,
# one folder per version, so a binary only ever runs its own helpers (plan D12). Used by
# the release workflow, and locally to test install.sh against a file:// URL.
#
# scripts/package.sh TARGET BINARY OUTDIR HELPER - the same, with the chip helper
# (scripts/build-chip-helper.sh) as libexec/fastsecrets/<version>/_fastsecrets-chip. Without
# HELPER the tarball has none: a machine without the macOS 26 SDK can still pack and test.
set -eu
[ $# -eq 3 ] || [ $# -eq 4 ] || { echo "usage: $0 TARGET BINARY OUTDIR [HELPER]" >&2; exit 2; }
target="$1"; binary="$2"; out="$3"; helper="${4:-}"
here="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$binary" ] || { echo "package: no binary at $binary" >&2; exit 1; }
# Test builds never ship. Each says so in its own bytes (src/hidden.rs `_chip`,
# chip-helper/main.swift), so this check needs neither to run on this machine.
if grep -q -a -F "FASTSECRETS-TEST-KEYS-BUILD" "$binary"; then
  echo "package: $binary is built with the feature insecure-test-keys-never-ship (it reads software test keys); never ship it" >&2; exit 1
fi
if [ -n "$helper" ]; then
  [ -f "$helper" ] || { echo "package: no helper at $helper" >&2; exit 1; }
  case "$target" in
    *-apple-darwin) ;;
    *) echo "package: the chip helper is for a Mac; target $target takes none" >&2; exit 1 ;;
  esac
  if grep -q -a -F "FASTSECRETS-CHIP-TEST-KEYS-BUILD" "$helper"; then
    echo "package: $helper is the test-keys build of the chip helper (--test-keys); never ship it" >&2; exit 1
  fi
  # macOS runs no unsigned code on Apple silicon: an unsigned helper packs a release whose
  # chip reads all fail. No codesign here (not a Mac) is a refusal too.
  codesign -v "$helper" 2>/dev/null || { echo "package: $helper is not signed (codesign -v failed)" >&2; exit 1; }
fi
version="$(cat "$here/libexec/fastsecrets/VERSION")"
# The version becomes a folder name: a digit first, and nothing that could make it a path.
case "$version" in
  [0-9]*) ;;
  *) echo "package: libexec/fastsecrets/VERSION does not start with a digit: $version" >&2; exit 1 ;;
esac
case "$version" in
  */*|*' '*) echo "package: libexec/fastsecrets/VERSION is not a plain version: $version" >&2; exit 1 ;;
esac
# The binary runs only the helper folder of its own version: one of another version packs
# a release whose helper commands all fail. A build for another system cannot be asked here.
if v_out="$("$binary" version </dev/null 2>/dev/null)"; then
  got=""
  set -f
  for w in $v_out; do got="$w"; done
  set +f
  [ "$got" = "$version" ] || { echo "package: $binary reports version '${got:-nothing}' but libexec/fastsecrets/VERSION is $version" >&2; exit 1; }
else
  # Any failure counts as "cannot run here": a shell may even try a foreign binary as a
  # script. install.sh asks the binary again on the machine it is installed on.
  echo "package: cannot run $binary on this machine (exit $?; a build for another system?): the check that it reports version $version was skipped" >&2
fi
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-pkg.XXXXXX")"
trap 'rm -rf "$work"' EXIT
d="$work/fastsecrets-$target"
lib="$d/libexec/fastsecrets/$version"
mkdir -p "$d/bin" "$lib"
cp "$binary" "$d/bin/fastsecrets"
chmod 755 "$d/bin/fastsecrets"
for f in "$here"/libexec/fastsecrets/*; do
  n="$(basename "$f")"
  cp "$f" "$lib/$n"
  case "$n" in VERSION|_fastsecrets-lib) chmod 644 "$lib/$n" ;; *) chmod 755 "$lib/$n" ;; esac
done
if [ -n "$helper" ]; then
  cp "$helper" "$lib/_fastsecrets-chip"
  chmod 755 "$lib/_fastsecrets-chip"
fi
cp "$here/LICENSE-APACHE" "$here/NOTICE" "$here/README.md" "$d/"
# COPYFILE_DISABLE: macOS tar would add a ._NAME member for each file with extended
# attributes; scripts/check-package.sh allows no member package.sh does not name. GNU tar
# ignores it.
(cd "$work" && COPYFILE_DISABLE=1 tar -czf "$out/fastsecrets-$target.tar.gz" "fastsecrets-$target")
echo "$out/fastsecrets-$target.tar.gz"
