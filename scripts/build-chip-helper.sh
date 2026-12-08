#!/bin/sh
# scripts/build-chip-helper.sh OUT [--test-keys] - build the chip helper, _fastsecrets-chip.
#
# One file for both Mac chips (arm64 and x86_64), deployment target macOS 14 (it starts
# there and answers "no, macOS older than 26"), signed ad hoc. Needs Xcode or the Command
# Line Tools with a macOS 26 SDK or later (CryptoKit's ML-KEM-768). Not part of
# `cargo build`, so `cargo install fastsecrets` keeps working on Linux and without Xcode.
#
# --test-keys builds the same source with software keys in place of the chip's (flag
# FASTSECRETS_TEST_KEYS), for tests on machines with no Secure Enclave; its answers say
# "test keys", and scripts/package.sh refuses it. Never ship one.
set -eu
usage() { echo "usage: $0 OUT [--test-keys]" >&2; exit 2; }
[ $# -ge 1 ] && [ $# -le 2 ] || usage
out="$1"
flag=""
if [ $# -eq 2 ]; then
  [ "$2" = "--test-keys" ] || usage
  flag="-D FASTSECRETS_TEST_KEYS"
fi
here="$(cd "$(dirname "$0")/.." && pwd)"
src="$here/chip-helper/main.swift"
sdk="$(xcrun --sdk macosx --show-sdk-path)"
work="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-chip.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# The helper that stays running names its socket and lock after its version
# (chip-<version>.sock), so it is compiled in: the binary's version, which
# libexec/fastsecrets/VERSION equals (a unit test checks). A plain version only.
version="$(cat "$here/libexec/fastsecrets/VERSION")"
case "$version" in
  [0-9]*) ;;
  *) echo "build-chip-helper: libexec/fastsecrets/VERSION does not start with a digit" >&2; exit 1 ;;
esac
case "$version" in
  *[!0-9A-Za-z.+-]*) echo "build-chip-helper: libexec/fastsecrets/VERSION is not a plain version" >&2; exit 1 ;;
esac
printf 'let helperVersion = "%s"\n' "$version" > "$work/version.swift"
for arch in arm64 x86_64; do
  # $flag is empty or one fixed flag pair: split on purpose.
  # shellcheck disable=SC2086
  xcrun --sdk macosx swiftc -O -sdk "$sdk" -target "$arch-apple-macos14.0" $flag -o "$work/$arch" "$src" "$work/version.swift"
done
lipo -create "$work/arm64" "$work/x86_64" -output "$work/_fastsecrets-chip"
codesign -s - -f "$work/_fastsecrets-chip" 2>/dev/null
codesign -v "$work/_fastsecrets-chip"
chmod 755 "$work/_fastsecrets-chip"
mkdir -p "$(dirname "$out")"
mv -f "$work/_fastsecrets-chip" "$out"
echo "$out"
