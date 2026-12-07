#!/bin/bash
# record-timing.sh OUT [MEASUREMENTS [--no-timing-mode]] - record one T22 run in OUT: a
# header that names the machine and the build, the positive control, then the run itself.
# Run it from anywhere; it needs the release build of the timing program (see README.md).
# MEASUREMENTS defaults to the harness default of 1,000,000 per comparison. A third argument
# --no-timing-mode records a run without the timing mode, for comparison only; the header
# says so. Exit status: the timing program's own.
# The recorded run measures with the timing mode (DIT) on where the machine has it; the
# script prints every timing mode line of the recorded run and its exit code to the terminal,
# so nobody has to open OUT to see them. Every line, not the first: the first is printed
# before measuring, and a later one says so if the run stopped because the bit read back wrong.
set -u
here="$(cd "$(dirname "$0")" && pwd)"
out="$1"; n="${2:-}"; nomode="${3:-}"
case "$nomode" in ""|--no-timing-mode) ;; *) echo "record-timing: the third argument can only be --no-timing-mode" >&2; exit 2 ;; esac
# The option is passed to the program only together with a count (see the recorded run
# below), so without one the header would name an option the run did not have.
[ -z "$nomode" ] || [ -n "$n" ] || { echo "record-timing: --no-timing-mode needs MEASUREMENTS" >&2; exit 2; }
bin="$here/target/release/timing"
[ -x "$bin" ] || { echo "record-timing: build the timing program first" >&2; exit 2; }
case "$(uname -s)" in
  Darwin) chip="$(sysctl -n machdep.cpu.brand_string)"; os="macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion))"; cores="$(sysctl -n hw.ncpu)" ;;
  *) chip="$(awk -F': ' '/model name/ { print $2; exit }' /proc/cpuinfo)"; os="$(uname -sr)"; cores="$(nproc)" ;;
esac
load() { uptime | sed 's/.*load average[s]*: *//'; }
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
# A machine that got only the program and this script has no compiler and no checkout to
# ask. There the two build facts come from whoever built the program: T22_RUSTC and
# T22_COMMIT, and T22_BUILT says where and for which target it was built. An empty value
# stops the script before it writes anything: a header with a blank line reads as complete.
rustc_v="${T22_RUSTC:-$(rustc --version 2>/dev/null)}"
commit="${T22_COMMIT:-$(git -C "$here" rev-parse --short HEAD 2>/dev/null)}"
[ -n "$rustc_v" ] && [ -n "$commit" ] || { echo "record-timing: no compiler version or no commit here; set T22_RUSTC and T22_COMMIT" >&2; exit 2; }
{
  echo "T22 timing run, fastsecrets-assurance"
  echo "date: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "machine: $chip, $cores cores, $(uname -m)"
  echo "os: $os"
  echo "rustc: $rustc_v"
  echo "harness commit: $commit"
  [ -z "${T22_BUILT:-}" ] || echo "built: $T22_BUILT"
  echo "timing program sha256: $(sha256 "$bin")"
  [ -z "$nomode" ] || echo "option: --no-timing-mode (a comparison run, measured without the timing mode)"
  echo "load average at start (1, 5, 15 min): $(load)"
  echo
  echo "== positive control"
} > "$out"
"$bin" --control >> "$out" 2>&1
echo "control exit: $?" >> "$out"
{ echo; echo "== recorded run"; } >> "$out"
if [ -n "$n" ]; then "$bin" ${nomode:+"$nomode"} --measurements "$n" --deadline-secs 14400 >> "$out" 2>&1; else "$bin" >> "$out" 2>&1; fi
rc=$?
echo "exit: $rc" >> "$out"
mode="$(awk '/^== recorded run/ { r = 1 } r && /^timing mode \(DIT\)/ { print "record-timing: " $0 }' "$out")"
echo "${mode:-record-timing: no timing mode line in the recorded run}"
echo "record-timing: recorded run exit: $rc"
echo "load average at end (1, 5, 15 min): $(load)" >> "$out"
exit $rc
