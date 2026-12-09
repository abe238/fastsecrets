#!/bin/bash
# fastsecrets' own names and home folder (plan 5.1, D5 to D8, B5, T9): no old name is
# read, no old folder is opened, `run` hands its command the environment D7 describes,
# every agent marker works alone and survives a nested call, and keychain items carry
# the fastsecrets: prefix. lib.sh sets every old name to a trap and checks the traps in
# finish(); this file adds the cases that need a closer look.
. "$(dirname "$0")/lib.sh"
mk_store
printf 'pw-for-site-9' | S login set example.com --user alice >/dev/null 2>&1
printf 'ro-dummy-value' | S set RO --scope mac --run-only >/dev/null 2>&1

# ---- the command's environment on the bash path of run (plan D7, B5) ----
# Made-up names: the removal goes by prefix, not by a list of known names.
child_env() {
  FASTSECRETS_X=made-up _FASTSECRETS_X=made-up SECRETS_MINE="the caller's own" "$FS" run "$@" -- /usr/bin/env
}
for marker in none FASTSECRETS_AGENT SECRETS_AGENT; do
  for spec in ALPHA P=login:example.com; do
    if [ "$marker" = none ]; then out="$(child_env "$spec" FASTSECRETS_REQ=GAMMA 2>/dev/null)"
    else out="$(env "$marker=1" FASTSECRETS_X=made-up _FASTSECRETS_X=made-up SECRETS_MINE="the caller's own" \
                  "$FS" run "$spec" FASTSECRETS_REQ=GAMMA -- /usr/bin/env 2>/dev/null)"; fi
    out="
$out
"  # every line, the first included, between newlines
    ours="$(printf '%s\n' "$out" | sed -n 's/^\(_\{0,1\}FASTSECRETS_[A-Za-z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')"
    want="FASTSECRETS_REQ "; [ "$marker" = FASTSECRETS_AGENT ] && want="FASTSECRETS_AGENT FASTSECRETS_REQ "
    eq "$marker $spec: of this tool's variables only the marker and the requested one reach the command" "$ours" "$want"
    has "$marker $spec: AGE_KEY as the caller set it" "$out" "
AGE_KEY=$AGE_KEY
"
    has "$marker $spec: SECRETS_DIR as the caller set it" "$out" "
SECRETS_DIR=$SECRETS_DIR
"
    has "$marker $spec: a made-up SECRETS_MINE as the caller set it" "$out" "
SECRETS_MINE=the caller's own
"
    has "$marker $spec: an old internal name is not this tool's any more" "$out" "
_SECRETS_AUDIT_OP=trap-op
"
    if [ "$marker" = SECRETS_AGENT ]; then has "SECRETS_AGENT is never removed" "$out" "
SECRETS_AGENT=1
"
    else hasnt "$marker $spec: SECRETS_AGENT is never set" "$out" "
SECRETS_AGENT="; fi
  done
done

# ---- agent mode: each marker alone, and inside run (plan D6, T9) ----
eq "a person reads a run-only secret" "$(S get RO)" "ro-dummy-value"
for marker in FASTSECRETS_AGENT SECRETS_AGENT; do
  rc "$marker=1 alone turns agent mode on (run-only refused)" 1 env "$marker=1" "$FS" get RO
  rc "$marker=1 alone turns agent mode on (rm refused)" 1 env "$marker=1" "$FS" rm ALPHA --yes
  # The nested call finds the store at the defaults, which is where this sandbox keeps it.
  out="$(env "$marker=1" "$FS" run --no-mask ALPHA -- "$FS" get RO 2>&1)"; r=$?
  eq "$marker: a nested fastsecrets inside run is still in agent mode" "$r" "1"
  has "$marker: and says why" "$out" "is run-only"
done
eq "and the nested call without a marker is a person's" "$(S run --no-mask ALPHA -- "$FS" get RO 2>/dev/null)" "ro-dummy-value"
eq "nothing was removed by the refused rm" "$(S get ALPHA)" "alpha-value-1"

# ---- the home folder (plan D5, rule 5) ----
# With no FASTSECRETS_* set, everything lives in ~/.fastsecrets (this sandbox's HOME).
eq "the defaults read ~/.fastsecrets/store with ~/.fastsecrets/key.txt" \
   "$(env -u FASTSECRETS_DIR -u FASTSECRETS_KEY -u FASTSECRETS_STATE_DIR "$FS" get GAMMA)" "gamma-value-3"
yes "the default state dir is ~/.fastsecrets/state" test -s "$HOME/.fastsecrets/state/access.log"
eq "made private" "$(perl -e 'printf "%o", (stat $ARGV[0])[2] & 0777' "$HOME/.fastsecrets/state")" "700"
# A folder that exists is used as it is, a link to one included (plan 5.1 rule 5).
mkdir "$T/elsewhere"; ln -s "$T/elsewhere" "$T/linked-state"
FASTSECRETS_STATE_DIR="$T/linked-state" "$FS" get GAMMA >/dev/null 2>&1
yes "a state dir that is a link to a folder is used: the log is written through it" test -s "$T/elsewhere/access.log"
# A link that leads nowhere: the folder function fails and creates nothing at the target,
# and the read still answers (the access log is best effort).
ln -s "$T/nowhere/state" "$T/dangling-state"
no "_private_dir fails on a link that leads nowhere" /bin/bash -c '. "$1/_fastsecrets-lib"; _private_dir "$2"' sh "$BIN" "$T/dangling-state"
eq "a read with its state dir a link to nowhere still answers" \
   "$(FASTSECRETS_STATE_DIR="$T/dangling-state" "$FS" get GAMMA 2>/dev/null)" "gamma-value-3"
no "and nothing was created where the link points" test -e "$T/nowhere"
H="$T/fresh"; mkdir -p "$H"
env -u FASTSECRETS_DIR -u FASTSECRETS_KEY -u FASTSECRETS_STATE_DIR HOME="$H" "$FS" key new --file >/dev/null 2>&1
yes "key new makes ~/.fastsecrets for the key" test -s "$H/.fastsecrets/key.txt"
eq "and ~/.fastsecrets is private" "$(perl -e 'printf "%o", (stat $ARGV[0])[2] & 0777' "$H/.fastsecrets")" "700"
no "and nothing under the old folders" test -e "$H/.config"
# The key's folder reached through a link (a ~/.fastsecrets kept elsewhere) works.
H2="$T/fresh2"; mkdir -p "$H2" "$T/keyhome"; ln -s "$T/keyhome" "$H2/.fastsecrets"
rc "key new --file with ~/.fastsecrets a link to a folder" 0 \
   env -u FASTSECRETS_DIR -u FASTSECRETS_KEY -u FASTSECRETS_STATE_DIR HOME="$H2" "$FS" key new --file
yes "the key is in the linked folder" test -s "$T/keyhome/key.txt"
# init with its store folder reached through a link works.
mkdir "$T/realstore"; ln -s "$T/realstore" "$T/linkstore"
rc "init with the store folder a link to a folder" 0 \
   env FASTSECRETS_DIR="$T/linkstore" FASTSECRETS_KEY="$T/initkey.txt" FASTSECRETS_STATE_DIR="$T/initstate" "$FS" init --file
yes "the store was made in the linked folder" test -d "$T/realstore/.git"
eq "with its format file, committed (plan D9)" "$(git -C "$T/realstore" show HEAD:format)" "1"

# ---- bash run fails closed when one of our variables cannot be removed ----
# A name no shell can unset. The native run strips it; the bash run (logins) stops.
rm -f "$T/ran-ab"
out="$(env 'FASTSECRETS_A.B=1' "$FS" run ALPHA -- /usr/bin/touch "$T/ran-ab" 2>&1)"; r=$?
no "bash run: a variable of ours that cannot be removed is an error" test "$r" = 0
no "and the command did not run" test -e "$T/ran-ab"
has "and it says why" "$out" "could not be removed"
# The check asks perl. On a machine with no perl an unmasked run still works: a PATH that
# holds everything this one does except perl (links made by the test's own perl; readdir,
# not glob, which would split a folder name that holds a space).
mkdir "$T/noperl"
perl -e 'my $to = shift; for my $d (split /:/, $ENV{PATH}) { opendir(my $h, $d) or next;
  for my $b (sort readdir $h) { next if $b eq "." or $b eq ".." or $b eq "perl" or -e "$to/$b" or -l "$to/$b";
  symlink "$d/$b", "$to/$b" } }' "$T/noperl"
no "the PATH for this case has no perl" env PATH="$T/noperl" /bin/sh -c 'command -v perl'
# Valid names of ours (FASTSECRETS_DIR and the rest, set by lib.sh, plus an internal one)
# are removed and the command runs.
out="$(PATH="$T/noperl" _FASTSECRETS_X=1 "$FS" run --no-mask ALPHA -- /usr/bin/env 2>/dev/null)"; r=$?
eq "bash run --no-mask with no perl: exit code" "$r" "0"
has "bash run --no-mask with no perl: the command got the secret" "$out" "ALPHA=alpha-value-1"
ours="$(printf '%s\n' "$out" | sed -n 's/^\(_\{0,1\}FASTSECRETS_[A-Za-z0-9_]*\)=.*/\1/p' | sort | tr '\n' ' ')"
eq "bash run --no-mask with no perl: none of this tool's variables reach the command" "$ours" ""
# With no perl, env and awk look instead: a name this bash may not list (bash 5 does not;
# 3.2 lists it and its unset fails) still stops the run.
rm -f "$T/ran-ab"
out="$(PATH="$T/noperl" env 'FASTSECRETS_A.B=1' "$FS" run --no-mask ALPHA -- /usr/bin/touch "$T/ran-ab" 2>&1)"; r=$?
no "bash run with no perl: a variable of ours that cannot be removed is an error" test "$r" = 0
no "and the command did not run" test -e "$T/ran-ab"
has "and it says why" "$out" "could not be removed"
# The stated limit, pinned as a decision: the look reads lines, so another program's value
# with a line that starts with FASTSECRETS_ also stops the run.
rm -f "$T/ran-ml"
out="$(PATH="$T/noperl" OTHER_TOOL_NOTE="first line
FASTSECRETS_LOOKALIKE=x" "$FS" run --no-mask ALPHA -- /usr/bin/touch "$T/ran-ml" 2>&1)"; r=$?
no "bash run with no perl: a value with a line that looks like ours is refused" test "$r" = 0
no "and the command did not run" test -e "$T/ran-ml"
has "and it says why" "$out" "could not be removed"

# ---- keychain item names (plan D8) ----
# A stand-in `security` that keeps items as files in $KC_DIR (named by service) and logs
# every call, so the read, write, read-back and prune paths run with no keychain at all.
# Writes arrive on `security -i` stdin with the value in hex; the log stays in $T.
mkdir "$T/kcstub" "$T/kc"
cat >"$T/kcstub/security" <<'PL'
#!/usr/bin/perl
use strict; use warnings;
my ($log, $dir) = @ENV{qw(KC_LOG KC_DIR)};
open(my $l, ">>", $log) or exit 1;
if (($ARGV[0] // "") eq "-i") {
  while (my $c = <STDIN>) {
    print $l "i $c";
    if ($c =~ /-s "([^"]*)" -X "([0-9a-f]*)"/) { open(my $f, ">", "$dir/$1") or exit 1; print $f pack("H*", $2); }
  }
  exit 0;
}
print $l "@ARGV\n";
my $svc = ""; for my $i (0 .. $#ARGV - 1) { $svc = $ARGV[$i + 1] if $ARGV[$i] eq "-s"; }
if ($ARGV[0] eq "find-generic-password") {
  exit 44 unless -e "$dir/$svc";
  if (grep { $_ eq "-w" } @ARGV) { open(my $f, "<", "$dir/$svc") or exit 1; local $/; print <$f>, "\n"; }
  exit 0;
}
exit(unlink("$dir/$svc") ? 0 : 44) if $ARGV[0] eq "delete-generic-password";
exit 0;
PL
chmod +x "$T/kcstub/security"
export KC_LOG="$T/kc.log" KC_DIR="$T/kc"
KC() { PATH="$T/kcstub:$PATH" FASTSECRETS_BACKEND=keychain FASTSECRETS_KEYCHAIN="$T/stub.keychain-db" "$FS" "$@"; }
# Another tool's item under a bare name, as the `secrets` CLI names them.
printf 'another tool' >"$T/kc/GAMMA"
yes "load fills the keychain" KC load --no-pull
yes "each item is written as fastsecrets:NAME" grep -q '^i add-generic-password .* -s "fastsecrets:ALPHA" ' "$KC_LOG"
yes "and read back under that name" test -f "$T/kc/fastsecrets:ALPHA"
no "never under the bare name" grep -q -- '-s "ALPHA"' "$KC_LOG"
eq "get reads fastsecrets:NAME" "$(KC get GAMMA)" "gamma-value-3"
yes "the read used the prefix" grep -q '^find-generic-password .* -s fastsecrets:GAMMA ' "$KC_LOG"
: >"$KC_LOG"
yes "rm" S rm GAMMA --yes
yes "a second load prunes the removed secret" KC load --no-pull
yes "the prune deleted fastsecrets:GAMMA" grep -q '^delete-generic-password .* -s fastsecrets:GAMMA' "$KC_LOG"
no "which is gone" test -e "$T/kc/fastsecrets:GAMMA"
eq "the other tool's item of the same name is untouched" "$(cat "$T/kc/GAMMA")" "another tool"
no "no call ever named an item without the prefix" grep -qE -- '-s "?(ALPHA|BETA|GAMMA|RO)"?( |$)' "$KC_LOG"
# The regression a link-refusing state dir caused: keychain backend, the state dir a link
# to a folder, a value changed. get must answer the new value, never the cached old one.
mkdir "$T/kcstate-real"; ln -s "$T/kcstate-real" "$T/kcstate"
KCS() { FASTSECRETS_STATE_DIR="$T/kcstate" KC "$@"; }
yes "load with a linked state dir" KCS load --no-pull
eq "get answers from the keychain" "$(KCS get ALPHA)" "alpha-value-1"
printf 'alpha-changed-1' | KCS set ALPHA --scope all >/dev/null 2>&1
eq "after a change get answers the new value" "$(KCS get ALPHA)" "alpha-changed-1"
finish
