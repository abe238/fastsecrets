#!/bin/bash
# scripts/check-local.sh [--chip-keys] [--fast] - the full check, on the owner's Mac.
#
# What GitHub's macOS runners used to run on every push (the test, core, assurance and chip
# jobs of the old ci.yml), run here instead, on the always-on M5. Hosted macOS minutes cost
# ten times Linux minutes, and an Apple silicon Mac on macOS 26 runs the real Secure Enclave
# tests that a hosted runner could only borrow. Linux stays covered by the one small job in
# .github/workflows/ci.yml.
#
#   --chip-keys  also run set C and the prompt-key test against the real chip. They make
#                throwaway chip keys held in memory only. Needs the machine owner's say-so,
#                as RELEASE-CHECKLIST.md says. (tests/chip_keynew_ci.rs is never run on a
#                person's Mac; release.yml's macos-26 build leg still checks the real chip.)
#   --fast       cargo test and the bash suite only.
#
# Each stock age version (1.3.2 and 1.4.0) is downloaded once into ~/.cache/fastsecrets-ci,
# checked against its SHA-256, and put first on PATH for its own pass. Nothing is installed
# system-wide. Writes a log per step under $OUT (printed at the end) and exits non-zero if
# any step failed; every step runs even after a failure, so one run shows every fault.
set -uo pipefail

chip_keys=false fast=false
for a in "$@"; do
  case "$a" in
    --chip-keys) chip_keys=true ;;
    --fast) fast=true ;;
    *) echo "usage: $0 [--chip-keys] [--fast]" >&2; exit 2 ;;
  esac
done

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"
[ "$(uname -s)" = Darwin ] || { echo "check-local: run this on a Mac (Linux is covered by ci.yml)"; exit 2; }
export CARGO_TERM_COLOR=never
cache="$HOME/.cache/fastsecrets-ci"
OUT="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-check.XXXXXX")"
mkdir -p "$cache"

failed="" passed=0
step() { # step NAME CMD...: run CMD, log to $OUT/NAME.log, record the result
  local name="$1"; shift
  printf '%-44s ' "$name"
  local t0=$SECONDS rc=0
  "$@" > "$OUT/$name.log" 2>&1 || rc=$?
  if [ "$rc" -eq 0 ]; then echo "ok   ($((SECONDS - t0))s)"; passed=$((passed + 1))
  else echo "FAIL ($((SECONDS - t0))s, exit $rc) -> $OUT/$name.log"; failed="$failed $name"; fi
}

# Stock age for this Mac, checked by SHA-256 (darwin-arm64 archives; the same releases
# ci.yml downloads for Linux).
age_sha() {
  case "$1" in
    v1.4.0) echo 4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876 ;;
    *) echo "" ;;
  esac
}
fetch_age() { # fetch_age VERSION: unpack into $cache/age-VERSION/age, print that folder
  local v="$1" d="$cache/age-$1"
  if [ ! -x "$d/age/age" ]; then
    rm -rf "$d"; mkdir -p "$d"
    curl -fsSL -o "$d/age.tar.gz" "https://github.com/FiloSottile/age/releases/download/$v/age-$v-darwin-arm64.tar.gz" || return 1
    local want; want="$(age_sha "$v")"
    if [ -n "$want" ]; then
      printf '%s  %s\n' "$want" "$d/age.tar.gz" | shasum -a 256 -c >/dev/null || { echo "age $v: SHA-256 mismatch" >&2; rm -rf "$d"; return 1; }
    else
      # First download of a version with no pinned hash: record it, so later runs compare.
      shasum -a 256 "$d/age.tar.gz" > "$d/age.tar.gz.sha256"
    fi
    tar -xzf "$d/age.tar.gz" -C "$d" || return 1
  fi
  [ ! -f "$d/age.tar.gz.sha256" ] || (cd "$d" && shasum -a 256 -c age.tar.gz.sha256 >/dev/null) || { echo "age $v: cached archive changed" >&2; return 1; }
  echo "$d/age"
}

age_pass() { # age_pass VERSION: cargo test and the bash suite with that stock age first on PATH
  local v="$1" bin
  bin="$(fetch_age "$v")" || { echo "cannot fetch age $v"; return 1; }
  PATH="$bin:$PATH" age --version
  PATH="$bin:$PATH" cargo test --locked && PATH="$bin:$PATH" tests/bash/run-all.sh
}

echo "fastsecrets check-local on $(sw_vers -productVersion) $(uname -m), $(git rev-parse --short HEAD)$(git diff --quiet || echo ' (dirty)')"
echo "logs: $OUT"
echo

step age-1.4.0 age_pass v1.4.0
step age-1.3.2 age_pass v1.3.2

if [ "$fast" = false ]; then
  step prelinked cargo test --locked --features prelink-frameworks --test cli software_key_read_loads_the_frameworks_only_in_the_prelinked_build
  step v0.6.0-tag sh -c 'git rev-parse -q --verify refs/tags/v0.6.0 >/dev/null || git fetch --no-tags --depth=1 origin refs/tags/v0.6.0:refs/tags/v0.6.0'
  step install-local sh -c 'cargo build --release --locked && tests/install-local.sh target/release/fastsecrets'
  docs_check() {
    local bin; bin="$(fetch_age v1.4.0)" || return 1
    tests/docs-check.sh && tests/docs-check.sh --self-test && cargo build --locked &&
      FASTSECRETS_TEST_STOCK_BIN="$bin" tests/upgrade-page.sh target/debug/fastsecrets
  }
  step docs-and-upgrade-page docs_check

  # The post-quantum core alone (never --workspace; see the old ci.yml), and the timing mode:
  # on Apple silicon the real switch must have been tested.
  core() {
    cargo test -p fastsecrets-core --locked -- --nocapture &&
      cargo test -p fastsecrets-core --locked --lib which_case_ran -- --nocapture | tee "$OUT/which-case.txt" &&
      grep -q "available here, the real switch was tested" "$OUT/which-case.txt"
  }
  step core core
  step assurance sh -c 'cargo test --locked --manifest-path crates/assurance/Cargo.toml -- --nocapture &&
    cargo build --locked --release --manifest-path crates/assurance/Cargo.toml --bin timing &&
    crates/assurance/target/release/timing --control'

  # The chip helper and the release package, as release.yml builds them.
  H="$OUT/helpers"
  step chip-helpers sh -c "scripts/build-chip-helper.sh '$H/chip/_fastsecrets-chip' && scripts/build-chip-helper.sh '$H/test/_fastsecrets-chip' --test-keys"
  step package sh -c "MACOSX_DEPLOYMENT_TARGET=14.0 cargo build --release --locked --target aarch64-apple-darwin &&
    scripts/package.sh aarch64-apple-darwin target/aarch64-apple-darwin/release/fastsecrets '$OUT/dist' '$H/chip/_fastsecrets-chip' &&
    scripts/check-package.sh '$OUT/dist/fastsecrets-aarch64-apple-darwin.tar.gz' aarch64-apple-darwin yes"
  step chip-decoys env FASTSECRETS_TEST_KEYS_HELPER="$H/test/_fastsecrets-chip" cargo test --locked --test chip_decoys -- --ignored
  step chip-set-b env CARGO_TARGET_DIR=target/test-keys FASTSECRETS_TEST_KEYS_HELPER="$H/test/_fastsecrets-chip" sh -c '
    cargo test --locked --features insecure-test-keys-never-ship --test chip_testkeys &&
    cargo test --locked --features insecure-test-keys-never-ship --test chip_served -- --test-threads=1'
  refusals() {
    local o="$OUT/pkg-refusals" t=aarch64-apple-darwin
    if scripts/package.sh "$t" target/test-keys/debug/fastsecrets "$o" > "$OUT/pkg1.txt" 2>&1; then echo "not refused: test-feature binary"; return 1; fi
    grep -q -F "built with the feature insecure-test-keys-never-ship" "$OUT/pkg1.txt" || { cat "$OUT/pkg1.txt"; return 1; }
    if scripts/package.sh "$t" target/debug/fastsecrets "$o" "$H/test/_fastsecrets-chip" > "$OUT/pkg2.txt" 2>&1; then echo "not refused: test-keys helper"; return 1; fi
    grep -q -F "test-keys build of the chip helper" "$OUT/pkg2.txt" || { cat "$OUT/pkg2.txt"; return 1; }
    [ ! -e "$o/fastsecrets-$t.tar.gz" ] || { echo "a tarball was left"; return 1; }
  }
  step package-refusals refusals

  if [ "$chip_keys" = true ]; then
    # Set C: stock age 1.4.0 and age-plugin-se 0.3.0 in a folder of their own, both checked.
    stock() {
      local d="$cache/stock" age_dir
      if [ ! -x "$d/age-plugin-se" ]; then
        rm -rf "$d"; mkdir -p "$d/dl"
        curl -fsSL -o "$d/dl/se.zip" https://github.com/remko/age-plugin-se/releases/download/v0.3.0/age-plugin-se-v0.3.0-macos.zip || return 1
        printf '%s  %s\n' c1950c6804d76ba8d7ea28bc935f56dedb6d38c4f99dd57998d3d07027e52df9 "$d/dl/se.zip" | shasum -a 256 -c >/dev/null || return 1
        (cd "$d/dl" && unzip -q se.zip -d se) || return 1
        install -m 755 "$d/dl/se/age-plugin-se" "$d/"
      fi
      age_dir="$(fetch_age v1.4.0)" || return 1
      for f in "$age_dir"/*; do [ "$(basename "$f")" = LICENSE ] || install -m 755 "$f" "$d/"; done
      echo "$d"
    }
    set_c() {
      local s; s="$(stock)" || return 1
      FASTSECRETS_TEST_CHIP_HELPER="$H/chip/_fastsecrets-chip" FASTSECRETS_TEST_STOCK_BIN="$s" \
        cargo test --locked --test chip_real -- --ignored --nocapture --test-threads=1 \
        --skip the_intel_mac_answers_no --skip a_key_that_needs_a_prompt_fails_at_once | tee "$OUT/set-c.txt" || return 1
      ! grep -q "DID NOT RUN" "$OUT/set-c.txt"
    }
    step chip-set-c set_c
    prompt_key() {
      local k="$OUT/chip-prompt-key"
      xcrun --sdk macosx swiftc -O -sdk "$(xcrun --sdk macosx --show-sdk-path)" -target arm64-apple-macos14.0 \
        -o "$k" tests/chip-prompt-key/main.swift && codesign -s - -f "$k" &&
      FASTSECRETS_TEST_CHIP_HELPER="$H/chip/_fastsecrets-chip" FASTSECRETS_TEST_PROMPT_KEYMAKER="$k" \
        cargo test --locked --test chip_real -- --exact a_key_that_needs_a_prompt_fails_at_once --ignored --nocapture
    }
    step chip-prompt-key prompt_key
  else
    echo "chip-set-c, chip-prompt-key: not run (pass --chip-keys)"
  fi

  leftovers() {
    local left=0 d
    if pgrep -fl '_fastsecrets-chip serve /tmp/(fsc|fsu|fst16)\.'; then echo "a served test's helper is still running"; left=1; fi
    for d in /tmp/fsc.* /tmp/fsu.* /tmp/fst16.*; do [ ! -e "$d" ] || { echo "left behind: $d"; left=1; }; done
    return "$left"
  }
  step no-leftovers leftovers
fi

echo
if [ -z "$failed" ]; then
  echo "ALL $passed STEPS PASSED ($(git rev-parse --short HEAD)); logs in $OUT"
else
  echo "FAILED:$failed (logs in $OUT)"
  exit 1
fi
