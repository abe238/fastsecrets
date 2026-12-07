#!/bin/bash
# diagnose-timing.sh OUT NAME [MEASUREMENTS] - record one T22 diagnosis run (timing --diag NAME,
# NAME is repro or arms) in OUT: the same header as record-timing.sh, the positive control,
# then the diagnosis. Its output is not a T22 reading. Run it from anywhere; it needs the
# release build of the timing program (see README.md). MEASUREMENTS is the count kept per arm
# and defaults to the harness default. Exit status: the diagnosis run's own.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
[ $# -ge 2 ] || { echo "usage: diagnose-timing.sh OUT repro|arms [MEASUREMENTS]" >&2; exit 2; }
out="$1"; name="$2"; n="${3:-}"
bin="$here/target/release/timing"
[ -x "$bin" ] || { echo "diagnose-timing: build the timing program first" >&2; exit 2; }
case "$(uname -s)" in
  Darwin) chip="$(sysctl -n machdep.cpu.brand_string)"; os="macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion))"; cores="$(sysctl -n hw.ncpu)" ;;
  *) chip="$(awk -F': ' '/model name/ { print $2; exit }' /proc/cpuinfo)"; os="$(uname -sr)"; cores="$(nproc)" ;;
esac
load() { uptime | sed 's/.*load average[s]*: *//'; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# The build facts, as in record-timing.sh: from T22_RUSTC, T22_COMMIT and T22_BUILT on a
# machine with no compiler and no checkout, and never blank.
rustc_v="${T22_RUSTC:-$(rustc --version 2>/dev/null)}"
commit="${T22_COMMIT:-$(git -C "$here" rev-parse --short HEAD 2>/dev/null)}"
[ -n "$rustc_v" ] && [ -n "$commit" ] || { echo "diagnose-timing: no compiler version or no commit here; set T22_RUSTC and T22_COMMIT" >&2; exit 2; }
{
  echo "T22 diagnosis, fastsecrets-assurance (not a T22 reading)"
  echo "date: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "machine: $chip, $cores cores, $(uname -m)"
  echo "os: $os"
  echo "rustc: $rustc_v"
  echo "harness commit: $commit"
  [ -z "${T22_BUILT:-}" ] || echo "built: $T22_BUILT"
  echo "timing program sha256: $(sha256 "$bin")"
  echo "load average at start (1, 5, 15 min): $(load)"
  echo
  echo "== positive control"
} > "$out"
"$bin" --control >> "$out" 2>&1
echo "control exit: $?" >> "$out"
echo >> "$out"
if [ -n "$n" ]; then
  echo "== timing --diag $name --measurements $n --deadline-secs 21600" >> "$out"
  "$bin" --diag "$name" --measurements "$n" --deadline-secs 21600 >> "$out" 2>&1
else
  echo "== timing --diag $name --deadline-secs 21600" >> "$out"
  "$bin" --diag "$name" --deadline-secs 21600 >> "$out" 2>&1
fi
rc=$?
echo "exit: $rc" >> "$out"
echo "load average at end (1, 5, 15 min): $(load)" >> "$out"
exit $rc
