#!/bin/sh
# scripts/package.sh TARGET BINARY OUTDIR - make the release tarball for one target.
#
# OUTDIR/fastsecrets-TARGET.tar.gz holds one folder, fastsecrets-TARGET/, with:
#   bin/fastsecrets  libexec/fastsecrets/*  LICENSE-APACHE  NOTICE  README.md
# The same layout install.sh, the Homebrew formula and the binary's hand-off expect
# (<prefix>/bin next to <prefix>/libexec/fastsecrets). Used by the release workflow, and
# locally to test install.sh against a file:// URL.
set -eu
[ $# -eq 3 ] || { echo "usage: $0 TARGET BINARY OUTDIR" >&2; exit 2; }
target="$1"; binary="$2"; out="$3"
here="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$binary" ] || { echo "package: no binary at $binary" >&2; exit 1; }
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-pkg.XXXXXX")"
trap 'rm -rf "$work"' EXIT
d="$work/fastsecrets-$target"
mkdir -p "$d/bin" "$d/libexec/fastsecrets"
cp "$binary" "$d/bin/fastsecrets"
chmod 755 "$d/bin/fastsecrets"
for f in "$here"/libexec/fastsecrets/*; do
  n="$(basename "$f")"
  cp "$f" "$d/libexec/fastsecrets/$n"
  case "$n" in VERSION|_fastsecrets-lib) chmod 644 "$d/libexec/fastsecrets/$n" ;; *) chmod 755 "$d/libexec/fastsecrets/$n" ;; esac
done
cp "$here/LICENSE-APACHE" "$here/NOTICE" "$here/README.md" "$d/"
(cd "$work" && tar -czf "$out/fastsecrets-$target.tar.gz" "fastsecrets-$target")
echo "$out/fastsecrets-$target.tar.gz"
