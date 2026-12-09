#!/bin/sh
# tests/harness/speed-prefix.sh PREFIX [--no-default-features] [--test-keys] - one install
# prefix for the chip-read timing harness, tests/chip_speed.rs (plan T16), in the packaged
# shape:
#
#   PREFIX/bin/fastsecrets                                  a copy of the release build
#   PREFIX/libexec/fastsecrets/<version>/_fastsecrets-chip  from scripts/build-chip-helper.sh
#   PREFIX/build-info.txt                                   what was built, with the hashes
#
# The binary is built as .github/workflows/release.yml builds a release:
# MACOSX_DEPLOYMENT_TARGET=14.0 and `cargo build --release --locked --target
# aarch64-apple-darwin`, with a CARGO_TARGET_DIR of its own per build kind
# (target/speed-<kind>), so two kinds never share build output. <version> is
# libexec/fastsecrets/VERSION, as scripts/package.sh names the folder: the binary finds the
# helper in its own version folder.
#
#   (no flag)              the prelinked build, --features prelink-frameworks ("default build"
#                          in T16's tables: the Cargo default through 0.6.0)
#   --no-default-features  the on-demand build (Apple's libraries loaded on first chip use): the
#                          Cargo default since 1.0.0, and the build the release ships
#   --test-keys            the feature insecure-test-keys-never-ship, and the helper's
#                          --test-keys build: software keys, never a chip key. Never ship one.
#
# Without --test-keys the helper is the chip build, for the real measurement only, on the
# Mac it runs on (RELEASE-CHECKLIST.md). PREFIX must not exist yet, or be empty.
set -eu
usage() { echo "usage: $0 PREFIX [--no-default-features] [--test-keys]" >&2; exit 2; }
[ $# -ge 1 ] || usage
prefix="$1"
shift
nodefault=0
testkeys=0
for a in "$@"; do
  case "$a" in
    --no-default-features) nodefault=1 ;;
    --test-keys) testkeys=1 ;;
    *) usage ;;
  esac
done
case "$prefix" in
  /*) ;;
  *) prefix="$(pwd)/$prefix" ;;
esac
if [ -e "$prefix" ] && [ -n "$(ls -A "$prefix")" ]; then
  echo "speed-prefix: $prefix is not empty" >&2; exit 1
fi
here="$(cd "$(dirname "$0")/../.." && pwd)"
version="$(cat "$here/libexec/fastsecrets/VERSION")"
case "$version" in
  [0-9]*) ;;
  *) echo "speed-prefix: libexec/fastsecrets/VERSION does not start with a digit" >&2; exit 1 ;;
esac
case "$version" in
  */*|*' '*) echo "speed-prefix: libexec/fastsecrets/VERSION is not a plain version" >&2; exit 1 ;;
esac

# What is built, read before the build.
commit="$(git -C "$here" rev-parse HEAD)"
if [ -z "$(git -C "$here" status --porcelain)" ]; then tree=clean; else tree=dirty; fi

target=aarch64-apple-darwin
kind=default
features="prelink-frameworks"
set -- --release --locked --target "$target"
if [ "$nodefault" = 1 ]; then
  kind=ondemand
  features="none (--no-default-features)"
  set -- "$@" --no-default-features
else
  set -- "$@" --features prelink-frameworks
fi
if [ "$testkeys" = 1 ]; then
  kind="$kind-test-keys"
  features="$features, insecure-test-keys-never-ship"
  set -- "$@" --features insecure-test-keys-never-ship
fi
target_dir="$here/target/speed-$kind"
(cd "$here" && MACOSX_DEPLOYMENT_TARGET=14.0 CARGO_TARGET_DIR="$target_dir" cargo build "$@")

lib="$prefix/libexec/fastsecrets/$version"
mkdir -p "$prefix/bin" "$lib"
cp "$target_dir/$target/release/fastsecrets" "$prefix/bin/fastsecrets"
chmod 755 "$prefix/bin/fastsecrets"
if [ "$testkeys" = 1 ]; then
  "$here/scripts/build-chip-helper.sh" "$lib/_fastsecrets-chip" --test-keys >/dev/null
  helper="test-keys build (scripts/build-chip-helper.sh --test-keys)"
else
  "$here/scripts/build-chip-helper.sh" "$lib/_fastsecrets-chip" >/dev/null
  helper="chip build (scripts/build-chip-helper.sh)"
fi

{
  echo "commit: $commit ($tree)"
  echo "build: MACOSX_DEPLOYMENT_TARGET=14.0 cargo build $*"
  echo "features: $features"
  echo "helper: $helper"
  echo "sha256:"
  (cd "$prefix" && shasum -a 256 bin/fastsecrets "libexec/fastsecrets/$version/_fastsecrets-chip")
} > "$prefix/build-info.txt"
echo "$prefix"
