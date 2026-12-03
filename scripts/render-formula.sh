#!/bin/sh
# scripts/render-formula.sh VERSION SHA256SUMS - print the Homebrew formula for a release,
# packaging/homebrew/fastsecrets.rb with its placeholders filled. Fails if a target's
# tarball has no line in SHA256SUMS, or if a placeholder is left over.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 VERSION SHA256SUMS" >&2; exit 2; }
version="$1"; sums="$2"
here="$(cd "$(dirname "$0")/.." && pwd)"
sum() {
  s="$(awk -v a="fastsecrets-$1.tar.gz" '$2 == a || $2 == "*" a { print $1; exit }' "$sums")"
  [ -n "$s" ] || { echo "render-formula: no sha256 for $1 in $sums" >&2; exit 1; }
  printf '%s' "$s"
}
a1="$(sum aarch64-apple-darwin)"; a2="$(sum x86_64-apple-darwin)"
a3="$(sum aarch64-unknown-linux-musl)"; a4="$(sum x86_64-unknown-linux-musl)"
out="$(sed -e "s/@VERSION@/$version/g" \
  -e "s/@SHA256_AARCH64_APPLE_DARWIN@/$a1/g" -e "s/@SHA256_X86_64_APPLE_DARWIN@/$a2/g" \
  -e "s/@SHA256_AARCH64_UNKNOWN_LINUX_MUSL@/$a3/g" -e "s/@SHA256_X86_64_UNKNOWN_LINUX_MUSL@/$a4/g" \
  "$here/packaging/homebrew/fastsecrets.rb")"
case "$out" in *@VERSION@*|*@SHA256_*) echo "render-formula: a placeholder was left unfilled" >&2; exit 1 ;; esac
printf '%s\n' "$out"
