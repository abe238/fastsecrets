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
set -eu
[ $# -eq 3 ] || { echo "usage: $0 TARGET BINARY OUTDIR" >&2; exit 2; }
target="$1"; binary="$2"; out="$3"
here="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$binary" ] || { echo "package: no binary at $binary" >&2; exit 1; }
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
cp "$here/LICENSE-APACHE" "$here/NOTICE" "$here/README.md" "$d/"
(cd "$work" && tar -czf "$out/fastsecrets-$target.tar.gz" "fastsecrets-$target")
echo "$out/fastsecrets-$target.tar.gz"
