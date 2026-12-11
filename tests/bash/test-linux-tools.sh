#!/bin/bash
# Systems without some of the small tools. column, shasum, perl, its Digest::SHA and cmp are
# each left out in turn: list, log and login list still line up their rows, a save works with sha256sum
# alone, and a save that cannot be made safely stops with one plain line and changes
# nothing. And 'fastsecrets log' exits 0 once it has printed.
. "$(dirname "$0")/lib.sh"
mk_store
L="$FASTSECRETS_STATE_DIR/access.log"; tab="$(printf '\t')"

# $T/rest links to every program on this PATH except five (readdir, as in test-names.sh).
# only TOOL...: from here on P is a PATH with $T/rest and, of the five, only TOOL...
mkdir "$T/rest"
perl -e 'my $to = shift; my %skip = map { $_ => 1 } qw(. .. column shasum sha256sum perl cmp);
  for my $d (split /:/, $ENV{PATH}) { opendir(my $h, $d) or next;
    for my $b (sort readdir $h) { next if $skip{$b} or -e "$to/$b" or -l "$to/$b"; symlink "$d/$b", "$to/$b" } }' "$T/rest"
only() {
  local t at
  rm -rf "$T/some"; mkdir "$T/some"
  P="$T/decoys:$T/nope:$T/some:$T/rest"
  for t in "$@"; do
    if at="$(command -v "$t")"; then ln -s "$at" "$T/some/$t"
    elif [ "$t" = sha256sum ]; then  # a macOS without one: the same line from shasum
      printf '#!/bin/sh\nexec "%s" -a 256\n' "$(command -v shasum)" >"$T/some/$t"; chmod +x "$T/some/$t"
    else fail "this machine has no $t, which the test needs"; fi
  done
}
# The scripts add Homebrew's folders at the end of PATH, where a left-out tool may be: the
# copy run here does not. Nothing else in it differs.
cp -R "$BIN" "$T/scripts"
sed 's|:/opt/homebrew/bin:/usr/local/bin"; export PATH|"; export PATH|' "$BIN/_fastsecrets-lib" >"$T/scripts/_fastsecrets-lib"
no "the scripts run here add no folder to PATH" grep -q '/usr/local/bin' "$T/scripts/_fastsecrets-lib"
# R COMMAND ARG...: S, with the scripts and the PATH above.
R() { local c="$1"; shift; PATH="$P" "$T/scripts/fastsecrets-$c" "$@"; }

state() { git -C "$FASTSECRETS_DIR" rev-parse HEAD; git -C "$FASTSECRETS_DIR" status --porcelain; git -C "$T/origin.git" rev-parse main; plain all; }
# saves DESC VALUE: a save of VALUE goes through, all the way to the remote.
saves() {
  local out r
  out="$(printf '%s' "$2" | R set ALPHA 2>&1)"; r=$?
  eq "$1: exit code" "$r" "0"
  has "$1: it says so" "$out" "pushed"
  eq "$1: the new value is there" "$(S get ALPHA)" "$2"
  eq "$1: and on the remote" "$(git -C "$T/origin.git" rev-parse main)" "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)"
}
# stops DESC LINE: a save exits 1 with LINE and no other, and changes nothing.
stops() {
  local was value out r
  was="$(state)"; value="$(S get ALPHA)"
  out="$(printf 'never-stored' | R set ALPHA 2>&1)"; r=$?
  eq "$1: exit code" "$r" "1"
  eq "$1: the line it prints" "$out" "$2"
  eq "$1: the old value is still there" "$(S get ALPHA)" "$value"
  eq "$1: nothing changed here or on the remote" "$(state)" "$was"
}

# ---- no column ----
printf 'pw-1' | S login set site.example --user alice --url https://site.example/login --scope mac >/dev/null 2>&1
printf 'pw-2' | S login set no-user.example --scope mac >/dev/null 2>&1
S get GAMMA >/dev/null
only shasum perl cmp
no "the PATH for this case has no column" env PATH="$P" /bin/sh -c 'command -v column'
eq "list with no column" "$(R list 2>&1)" "NAME   SCOPE
ALPHA  all
BETA   all
GAMMA  mac"
eq "login list with no column: an empty username is a dash, each cell in its column" "$(R login list 2>&1)" \
"NAME             USERNAME  URL                         SCOPE
site.example     alice     https://site.example/login  mac
no-user.example  -         -                           mac"
out="$(R log 2>&1)"
eq "log with no column: the titles" "$(printf '%s\n' "$out" | sed -n "1s/   */$tab/gp")" \
   "$(printf 'TIME (UTC)\tACTION\tNAME\tAGENT\tCALLER\tFOLDER')"
eq "log with no column: each cell as it was logged" "$(printf '%s\n' "$out" | sed -e 1d -e "s/   */$tab/g")" "$(tail -n 30 "$L")"
# In every row a column starts where its title does, after a space.
starts='NR == 1 { n = split("ACTION NAME AGENT CALLER FOLDER", t, " "); for (i = 1; i <= n; i++) at[i] = index($0, t[i]) }
  { for (i = 1; i <= n; i++) if (substr($0, at[i] - 1, 1) != " " || substr($0, at[i], 1) == " ") bad = 1 } END { exit bad }'
yes "log with no column: the rows line up" awk "$starts" <(printf '%s\n' "$out")

# ---- the digest a save compares ----
saves "a save with shasum" "value-a"
only sha256sum perl cmp
no "the PATH for this case has no shasum" env PATH="$P" /bin/sh -c 'command -v shasum'
saves "a save with sha256sum alone" "value-b"
was="$(state)"
has "the same value again is no change" "$(printf 'value-b' | R set ALPHA 2>&1)" "fastsecrets edit: no changes"
eq "and nothing is written" "$(state)" "$was"
# Two digests that are both empty would be equal: a change would read as none, with exit 0.
need="fastsecrets: needs shasum or sha256sum; install one and try again"
only perl cmp
no "the PATH for this case has neither digest tool" env PATH="$P" /bin/sh -c 'command -v shasum || command -v sha256sum'
stops "a save with neither digest tool" "$need"
printf '#!/bin/sh\nexit 0\n' >"$T/some/shasum"; chmod +x "$T/some/shasum"
stops "a save with a digest tool that prints nothing" "$need"
digest() { PATH="$P" /bin/bash -c '. "$1/_fastsecrets-lib"; printf abc | _sha256' sh "$T/scripts" 2>/dev/null; }
eq "a digest that failed prints nothing" "$(digest)" ""
no "and is a failure" digest
abc="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
only shasum; eq "the digest from shasum" "$(digest)" "$abc"
only sha256sum; eq "the digest from sha256sum" "$(digest)" "$abc"

# ---- --copy, whose later clear compares digests, on a stand-in clipboard ($T/clip) ----
# copy VALUE [SINCE]: copies VALUE, then SINCE as the person would, and waits for the clear.
copy() {
  # shellcheck disable=SC2016
  PATH="$P" CLIP="$T/clip" FASTSECRETS_COPY_SECONDS=1 /bin/bash -c '. "$1/_fastsecrets-lib"
    _clip() { case "$1" in copy) cat >"$CLIP" ;; paste) cat "$CLIP"; echo ;; *) : >"$CLIP" ;; esac; }
    _clip_copy "fastsecrets get" "$2"; r=$?
    [ -z "$3" ] || printf "%s" "$3" >"$CLIP"
    wait; exit $r' sh "$T/scripts" "$1" "${2:-}"
}
for tool in shasum sha256sum; do
  only "$tool"
  eq "a copy, with $tool: it says so" "$(copy value-c 2>&1)" "fastsecrets get: copied to the clipboard; it clears in 1s"
  eq "and it is cleared" "$(cat "$T/clip")" ""
  copy value-c "copied since" >/dev/null 2>&1
  eq "with $tool, something copied since is not wiped" "$(cat "$T/clip")" "copied since"
done
only
printf 'as it was' >"$T/clip"
eq "a copy with neither digest tool stops" "$(copy value-c 2>&1)" "$need"
no "with a failure" copy value-c
eq "before it puts anything on the clipboard" "$(cat "$T/clip")" "as it was"

# ---- no perl, no cmp ----
only shasum cmp
no "the PATH for this case has no perl" env PATH="$P" /bin/sh -c 'command -v perl'
stops "a save with no perl" "fastsecrets edit: needs perl; install it and try again"
eq "load with no perl" "$(R load --no-pull 2>&1)" "fastsecrets load: needs perl; install it and try again"
rc "is a failure" 1 R load --no-pull
eq "log seal with no perl" "$(R log seal 2>&1)" "fastsecrets log seal: needs perl; install it and try again"
only shasum perl
no "the PATH for this case has no cmp" env PATH="$P" /bin/sh -c 'command -v cmp'
stops "a save with no cmp" "fastsecrets edit: needs cmp; install it and try again"
only shasum perl cmp
saves "a save with all three back" "value-c"

# ---- a perl without Digest::SHA, as Fedora's own ----
rc "the seals check out so far" 0 S log verify
only sha256sum perl cmp
mkdir -p "$T/no-sha/Digest"; printf 'die "left out";\n' >"$T/no-sha/Digest/SHA.pm"
at="$(command -v perl)"; rm "$T/some/perl"
printf '#!/bin/sh\nexec "%s" "-I%s" "$@"\n' "$at" "$T/no-sha" >"$T/some/perl"; chmod +x "$T/some/perl"
no "the perl for this case has no Digest::SHA" env PATH="$P" perl -MDigest::SHA -e 1
yes "but it runs" env PATH="$P" perl -e 1
saves "a save with no Digest::SHA" "value-d"
hasnt "and no perl error" "$(printf 'value-e' | R set ALPHA 2>&1)" "Digest"
eq "the save sealed the log" "$(git -C "$FASTSECRETS_DIR" log -1 --name-only --format= | grep -c '^audit-seals/')" "1"
has "log verify with no Digest::SHA agrees" "$(R log verify 2>&1)" "OK: "
rc "with success" 0 R log verify
rc "and so does one with it: the digests are the same" 0 S log verify
S get BETA >/dev/null
has "log seal with no Digest::SHA" "$(R log seal 2>&1)" "fastsecrets log seal: sealed, pushed"
rc "still checks out" 0 S log verify
cp "$L" "$T/log.kept"; sed '1s/T/t/' "$T/log.kept" >"$L"
has "a changed line shows, with no Digest::SHA" "$(R log verify 2>&1)" "changed after this seal"
rc "as a failure" 1 R log verify
cp "$T/log.kept" "$L"
rm "$T/some/sha256sum"; was="$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)"; S get BETA >/dev/null
has "with no sha256sum either, log seal names what is missing" "$(R log seal 2>&1)" "needs sha256sum, or the Digest::SHA module for perl"
no "as a failure" R log seal
eq "and seals nothing" "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)$(git -C "$FASTSECRETS_DIR" status --porcelain)" "$was"

# ---- what 'fastsecrets log' exits with ----
names() { S log "$@" 2>&1 | sed 1d | awk '{ printf "%s ", $3 }'; }
line() { printf '2026-01-01T00:00:00Z\tget\t%s\t-\t1:test\t/\n' "$1"; }
rm -f "$L" "$L.1"
rc "nothing logged yet" 1 S log
line NEWER >"$L"
rc "log before the log has rotated" 0 S log
eq "shows its entry" "$(names)" "NEWER "
rc "log NAME, with entries" 0 S log NEWER
rc "log NAME, with none" 0 S log NOSUCH
eq "shows the titles alone" "$(S log NOSUCH 2>&1 | wc -l | tr -d ' ')$(S log NOSUCH | cut -c1-10)" "1TIME (UTC)"
line OLDER >"$L.1"
rc "log after it has" 0 S log
eq "shows the older file first" "$(names)" "OLDER NEWER "
eq "and counts back over both" "$(names -n 1)" "NEWER "
rm -f "$L"
rc "log with access.log.1 alone" 0 S log
eq "shows it" "$(names)" "OLDER "
finish
