#!/bin/bash
# secret-flow.sh - does any branch or memory address in src/pq/mlkem.rs depend on a secret?
# Builds src/bin/secret_flow.rs at four settings (plain x86-64 and x86-64-v3, opt-level 3
# and s) and runs each under valgrind, with and without the control. Linux on x86-64, with
# valgrind installed. Exit: 0 when only the public matrix sampling is reported and every
# control is seen, else 1.
set -u
cd "$(dirname "$0")" || exit 2
command -v valgrind > /dev/null || { echo "secret-flow: valgrind is not installed" >&2; exit 2; }
log="$(mktemp)"; trap 'rm -f "$log"' EXIT
bad=0
# The functions memcheck names as depending on undefined bits, one per line, once each.
seen() { awk '/depends on uninitialised|Use of uninitialised/ { want = 1; next } want && / at 0x/ { sub(/.*0x[0-9A-F]+: /, ""); sub(/ \(.*/, ""); sub(/.*::/, ""); print; want = 0 }' "$log" | sort -u | tr '\n' ' '; }
for cpu in x86-64 x86-64-v3; do
  for opt in 3 s; do
    dir="target/secret-flow/$cpu-$opt"
    RUSTFLAGS="-C target-cpu=$cpu" CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=none \
      cargo build --locked --release --bin secret-flow --target-dir "$dir" > "$log" 2>&1 || { cat "$log" >&2; exit 2; }
    for mode in run control; do
      valgrind --error-limit=no "$dir/release/secret-flow" "$mode" > "$log" 2>&1 || { cat "$log" >&2; exit 2; }
      got="$(seen)"
      case "$mode" in run) want="sample_matrix " ;; *) want="leaky_control sample_matrix " ;; esac
      if [ "$got" = "$want" ]; then verdict=ok; else verdict=FAIL; bad=1; fi
      echo "$cpu opt-level $opt $mode: depends on undefined bits in: ${got:-nothing }| $verdict"
    done
  done
done
exit $bad
