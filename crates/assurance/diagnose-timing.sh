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
{
  echo "T22 diagnosis, fastsecrets-assurance (not a T22 reading)"
  echo "date: $(date -u '+%Y-%m-%d %H:%M UTC')"
  echo "machine: $chip, $cores cores, $(uname -m)"
  echo "os: $os"
  echo "rustc: $(rustc --version)"
  echo "harness commit: $(git -C "$here" rev-parse --short HEAD)"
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
