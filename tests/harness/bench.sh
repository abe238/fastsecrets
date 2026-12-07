#!/bin/bash
# bench.sh BIN STORE_DIR KEY [N] [options] - timing for fastsecrets (DESIGN.md 7.4).
#
# Times `BIN get NAME...` N times (default 300), a fresh process per call, stdout and
# stderr to /dev/null, and reports min/p50/p95/p99/max/mean in ms plus the load average
# before and after. Values are never printed. Pure bash + perl (Time::HiRes); runs on
# macOS and Linux, and needs neither age nor the bash tool.
#
#   STORE_DIR  the secrets dir (the one holding store/), or the store/ dir itself
#   KEY        the identity file (FASTSECRETS_KEY)
#
# Options:
#   --name NAME     name to read (required; repeat it for a multi-name read)
#   --cold          delete $STATE/fast-index before every call (cold read: full scan)
#   --concurrent    20 concurrent reads per batch (each call still timed on its own)
#   --jobs K        batch size for --concurrent (default 20)
#   --state DIR     state dir (default: a new temp dir, removed afterwards)
#   --gate-p50 MS   exit 1 unless p50 < MS
#   --gate-p99 MS   exit 1 unless p99 < MS
#
# Exit: 0 ok, 1 a call failed (any non-zero exit) or a gate failed, 2 usage.
set -uo pipefail

usage() { sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; }

pos=(); names=(); cold=0; jobs=1; conc_k=20; state=""; gate50=""; gate99=""
while [ $# -gt 0 ]; do
  case "$1" in
    --name) [ $# -ge 2 ] || { usage >&2; exit 2; }; names+=("$2"); shift 2 ;;
    --cold) cold=1; shift ;;
    --concurrent) jobs="$conc_k"; shift ;;
    --jobs) [ $# -ge 2 ] || { usage >&2; exit 2; }; conc_k="$2"; [ "$jobs" = 1 ] || jobs="$2"; shift 2 ;;
    --state) [ $# -ge 2 ] || { usage >&2; exit 2; }; state="$2"; shift 2 ;;
    --gate-p50) [ $# -ge 2 ] || { usage >&2; exit 2; }; gate50="$2"; shift 2 ;;
    --gate-p99) [ $# -ge 2 ] || { usage >&2; exit 2; }; gate99="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    --*) echo "bench: unknown option: $1" >&2; exit 2 ;;
    *) pos+=("$1"); shift ;;
  esac
done
[ ${#pos[@]} -ge 3 ] && [ ${#pos[@]} -le 4 ] || { usage >&2; exit 2; }
[ ${#names[@]} -ge 1 ] || { echo "bench: --name NAME is required" >&2; exit 2; }
BIN="${pos[0]}"; STORE_DIR="${pos[1]}"; KEY="${pos[2]}"; N="${pos[3]:-300}"
case "$N" in ''|*[!0-9]*) echo "bench: N must be a number" >&2; exit 2 ;; esac
case "$jobs" in ''|*[!0-9]*|0) echo "bench: --jobs must be a positive number" >&2; exit 2 ;; esac
[ -x "$BIN" ] || { echo "bench: not executable: $BIN" >&2; exit 2; }
STORE_DIR="${STORE_DIR%/}"
[ "$(basename "$STORE_DIR")" = store ] && STORE_DIR="$(dirname "$STORE_DIR")"
[ -d "$STORE_DIR/store" ] || { echo "bench: no store/ in $STORE_DIR" >&2; exit 2; }
[ -f "$KEY" ] || { echo "bench: no key file: $KEY" >&2; exit 2; }

tmpstate=""
if [ -z "$state" ]; then
  tmpstate="$(mktemp -d "${TMPDIR:-/tmp}/sfbench.XXXXXX")" || exit 2
  state="$tmpstate"
  trap 'rm -rf "$tmpstate"' EXIT
fi
export FASTSECRETS_DIR="$STORE_DIR" FASTSECRETS_KEY="$KEY" FASTSECRETS_STATE_DIR="$state"

# Prime and verify: a fast failure would otherwise look like an excellent p50.
"$BIN" get "${names[@]}" >/dev/null 2>&1; rc=$?
if [ "$rc" != 0 ]; then
  echo "bench: priming call failed with exit $rc (check --name, the key and the store); nothing timed" >&2
  exit 1
fi
mode=warm; [ "$cold" = 1 ] && mode=cold
note=""
if [ "$cold" = 1 ] && [ ! -e "$state/fast-index" ]; then
  note="note: no fast-index after the priming call (Linux, or index not used): --cold equals warm here"
fi

perl -MTime::HiRes=time -MPOSIX -e '
  use strict; use warnings;
  my ($n, $jobs, $cold, $index, $g50, $g99, $label, $note, @cmd) = @ARGV;
  sub loadavg {
    if (open my $f, "<", "/proc/loadavg") { my @l = split " ", scalar <$f>; return "@l[0..2]"; }
    my $s = `sysctl -n vm.loadavg 2>/dev/null`; $s =~ s/[{}]//g; $s =~ s/^\s+|\s+$//g; return $s;
  }
  # fork + exec + waitpid: the time covers process creation, the whole run and exit.
  sub run_batch {
    my ($k, @c) = @_;
    my (%start, @t, @rc);
    for (1 .. $k) {
      my $t0 = time;
      my $pid = fork; die "fork: $!" unless defined $pid;
      if ($pid == 0) {
        open STDIN, "<", "/dev/null"; open STDOUT, ">", "/dev/null"; open STDERR, ">", "/dev/null";
        { exec { $c[0] } @c }; POSIX::_exit(127);
      }
      $start{$pid} = $t0;
    }
    while (%start) {
      my $pid = waitpid(-1, 0); last if $pid <= 0;
      my $t1 = time; my $st = $?;
      next unless exists $start{$pid};
      push @t, ($t1 - delete $start{$pid}) * 1000;
      push @rc, ($st & 127) ? 128 + ($st & 127) : $st >> 8;
    }
    return (\@t, \@rc);
  }
  sub stats {
    my @s = sort { $a <=> $b } @_; my $c = @s; my $sum = 0; $sum += $_ for @s;
    my $p = sub { my $i = int($_[0] / 100 * $c + 0.999999) - 1; $i = 0 if $i < 0; $s[$i] };
    return (min => $s[0], p50 => $p->(50), p95 => $p->(95), p99 => $p->(99), max => $s[-1], mean => $sum / $c);
  }
  my $fmt = sub { my %s = @_; sprintf "min=%.2f p50=%.2f p95=%.2f p99=%.2f max=%.2f mean=%.2f", @s{qw(min p50 p95 p99 max mean)} };

  my $true = -x "/usr/bin/true" ? "/usr/bin/true" : "/bin/true";
  my $la0 = loadavg();
  run_batch(1, $true);  # warm the fork path
  my @floor; for (1 .. 50) { my ($t) = run_batch(1, $true); push @floor, @$t; }
  my (@all, %fails); my $done = 0;
  while ($done < $n) {
    my $k = $jobs; $k = $n - $done if $k > $n - $done;
    unlink $index if $cold;
    my ($t, $rc) = run_batch($k, @cmd);
    push @all, @$t; for (@$rc) { $fails{$_}++ if $_ } $done += $k;
  }
  my $la1 = loadavg();
  my %s = stats(@all); my %f = stats(@floor);
  my $nf = 0; $nf += $_ for values %fails;
  print "bench: $label\n";
  print "load average before: $la0  after: $la1\n";
  print "harness floor ($true, n=50): ", $fmt->(%f), "\n";
  print "timing ms (n=", scalar(@all), "): ", $fmt->(%s), "\n";
  print "$note\n" if $note ne "";
  my $bad = 0;
  if ($nf) { print "FAIL: $nf of ", scalar(@all), " calls exited non-zero (", join(", ", map { "exit $_ x$fails{$_}" } sort keys %fails), ")\n"; $bad = 1 }
  else { print "calls failed: 0\n" }
  if ($g50 ne "") { my $ok = $s{p50} < $g50; printf "GATE p50 < %s ms: %s (p50=%.2f)\n", $g50, $ok ? "PASS" : "FAIL", $s{p50}; $bad = 1 unless $ok }
  if ($g99 ne "") { my $ok = $s{p99} < $g99; printf "GATE p99 < %s ms: %s (p99=%.2f)\n", $g99, $ok ? "PASS" : "FAIL", $s{p99}; $bad = 1 unless $ok }
  exit $bad;
' "$N" "$jobs" "$cold" "$state/fast-index" "$gate50" "$gate99" \
  "bin=$BIN mode=$mode concurrency=$jobs names=${#names[@]} n=$N host=$(uname -n) os=$(uname -sm)" \
  "$note" "$BIN" get "${names[@]}"
