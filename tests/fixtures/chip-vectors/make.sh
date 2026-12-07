#!/bin/bash
# Remakes the chip-entry vectors that src/chip.rs reads (T19): secrets from Apple CryptoKit
# and a file from stock age 1.4.0, never from the reader's own joining code. Every key is
# made-up test data or the plugin's own test key; none protects anything.
#
# Usage: make.sh STOCK_AGE_BIN_DIR PLUGIN_SRC AGE_CRATE_SRC
#   STOCK_AGE_BIN_DIR  folder holding stock age 1.4.0 (`age`); only it, /usr/bin and /bin
#                      are on PATH, so no other age is found
#   PLUGIN_SRC         age-plugin-se source at v0.3.0 (reads Tests/PluginTests.swift)
#   AGE_CRATE_SRC      the age crate 0.13.0 source (reads src/native/tagpq.rs)
# macOS 26 or later (CryptoKit's MLKEM768). Rerunning changes the .age file (age picks fresh
# randomness), never the recipient.
set -eu
[ $# -eq 3 ] || { echo "usage: make.sh STOCK_AGE_BIN_DIR PLUGIN_SRC AGE_CRATE_SRC" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
fixtures=$(dirname "$here")
repo=$(cd "$fixtures/../.." && pwd)
"$1/age" --version | grep -q '^v1\.4\.0' || { echo "make.sh: $1/age is not age 1.4.0" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
xcrun --sdk macosx swiftc -O -sdk "$(xcrun --sdk macosx --show-sdk-path)" -o "$work/vectors" "$here/vectors.swift"
PATH="$1:/usr/bin:/bin" /usr/bin/python3 -I "$here/make.py" "$1/age" "$work/vectors" \
  "$fixtures/vector.plain" "$2/Tests/PluginTests.swift" "$3/src/native/tagpq.rs" \
  "$repo/crates/core/tests/chip-example.recipient" "$here"
