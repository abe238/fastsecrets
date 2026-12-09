#!/bin/bash
# Access-log seals: set, rm, load and 'log seal' commit a seal of this machine's access
# log to audit-seals/<machine-id>.txt and push it; 'log verify' rechecks every seal,
# names the one that fails, counts what is not sealed yet, and follows rotation.
. "$(dirname "$0")/lib.sh"
mk_store
L="$T/state/access.log"

rc "verify with no seals yet fails" 1 S log verify
has "and says so" "$(S log verify 2>&1)" "no seals for this machine yet"
S get ALPHA >/dev/null; S get BETA >/dev/null

# ---- a set seals the log in the commit it pushes ----
printf 'v1' | S set NEWONE --scope all >/dev/null 2>&1
ID="$(cat "$T/state/machine-id")"
SEALS="$FASTSECRETS_DIR/audit-seals/$ID.txt"
yes "the seal file exists" test -s "$SEALS"
eq "the seal is in the set's own commit" "$(git -C "$FASTSECRETS_DIR" show --name-only --format= HEAD | sort | tr '\n' ' ')" "audit-seals/$ID.txt store/all.env.age "
yes "and it was pushed" test "$(git -C "$T/origin.git" show "main:audit-seals/$ID.txt")" = "$(cat "$SEALS")"
yes "nothing left uncommitted" test -z "$(git -C "$FASTSECRETS_DIR" status --porcelain)"
line1="$(head -1 "$SEALS")"
eq "a seal is: time, offset, sha256 of the log up to it" "$(printf '%s' "$line1" | awk '{print NF}')" "3"
want="$(head -c "$(printf '%s' "$line1" | cut -d' ' -f2)" "$L" | shasum -a 256 | cut -d' ' -f1)"
eq "the sha256 is of the log bytes before the offset" "$(printf '%s' "$line1" | cut -d' ' -f3)" "$want"
eq "the offset covers the set's own log line" "$(printf '%s' "$line1" | cut -d' ' -f2)" "$(wc -c <"$L" | tr -d ' ')"
out="$(S log verify 2>&1)"; r=$?
eq "verify passes" "$r" "0"
has "and says OK up to the newest seal" "$out" "OK: 1 seal(s) match"
has "with nothing unsealed" "$out" "unsealed: 0 bytes"
has "and the seals match the remote copy" "$out" "remote: 1 of 1 seal line(s)"
hasnt "and no shell error on the way out" "$out" "unbound variable"

# ---- reads after a seal are counted as unsealed, never fail ----
S get ALPHA >/dev/null
out="$(S log verify 2>&1)"; r=$?
eq "an unsealed read still verifies" "$r" "0"
hasnt "and is not 0 bytes" "$out" "unsealed: 0 bytes"
head_before="$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)"
out="$(S log seal 2>&1)"; r=$?
eq "log seal succeeds" "$r" "0"
has "and pushes" "$out" "sealed, pushed"
yes "as its own commit" test "$(git -C "$FASTSECRETS_DIR" log -1 --format=%s)" = "fastsecrets log seal: $ID"
yes "local and remote agree" test "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" = "$(git -C "$T/origin.git" rev-parse main)"
has "now nothing is unsealed" "$(S log verify 2>&1)" "unsealed: 0 bytes"
head_before="$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)"
has "nothing new: no seal" "$(S log seal 2>&1)" "nothing new to seal"
eq "and no commit" "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" "$head_before"

# ---- a change to a sealed line is named; restoring it passes again ----
cp "$L" "$T/log.bak"
perl -pi -e 's/\tALPHA\t/\tALPHX\t/ if $. == 1' "$L"
out="$(S log verify 2>&1)"; r=$?
eq "an edited sealed line fails verify" "$r" "1"
has "naming the first seal that covers it" "$out" "FAILED: line 1 ("
has "and saying what changed" "$out" "changed after this seal"
has "no earlier seal checks out" "$out" "no earlier seal checks out"
cp "$T/log.bak" "$L"
yes "restored, it verifies" S log verify
# A change after the first seal: the first still checks out and is named as the last good one.
perl -pi -e 's/^(\S+)\tget\tALPHA/$1\tget\tALPHZ/ if $. == 4' "$L"
out="$(S log verify 2>&1)"; r=$?
eq "a change after the first seal fails" "$r" "1"
has "the first seal still checks out" "$out" "the log checks out up to the seal on line 1"
hasnt "the first seal is not blamed" "$out" "FAILED: line 1 "
cp "$T/log.bak" "$L"
# Removing lines (or the whole log) is named too.
head -1 "$T/log.bak" >"$L"
has "a truncated log is named" "$(S log verify 2>&1)" "lines were removed"
cp "$T/log.bak" "$L"

# ---- the seals here must still match the pushed copy ----
cp "$SEALS" "$T/seals.bak"
perl -pi -e 's/^(\S+) (\d+) (\S+)$/$1 $2 0000000000000000000000000000000000000000000000000000000000000000/ if $. == 1' "$SEALS"
out="$(S log verify 2>&1)"; r=$?
eq "a rewritten local seal fails" "$r" "1"
has "and differs from the remote copy" "$out" "differ from the copy last fetched from the remote"
cp "$T/seals.bak" "$SEALS"
yes "restored, it verifies" S log verify

# ---- rotation ----
pad() { perl -e 'print "2026-01-01T00:00:00Z\tget\tPAD\t-\t1:pad\t/\n" x 30000' >>"$L"; }
pad; S log seal >/dev/null 2>&1
S get ALPHA >/dev/null      # the log is over 1 MiB: this read rotates it
yes "the log rotated" test -s "$L.1"
out="$(S log verify 2>&1)"; r=$?
eq "a rotation not sealed yet still verifies" "$r" "0"
has "and is reported" "$out" "rotated since the newest seal"
S log seal >/dev/null 2>&1
has "the next seal records the rotation" "$(cat "$SEALS")" " rotated"
out="$(S log verify 2>&1)"; r=$?
eq "after it, verify passes" "$r" "0"
has "with nothing unsealed" "$out" "unsealed: 0 bytes"
# A sealed line in what is now access.log.1 is still checked.
cp "$L.1" "$T/log1.bak"
perl -pi -e 's/\tALPHA\t/\tALPHX\t/ if $. == 1' "$L.1"
out="$(S log verify 2>&1)"; r=$?
eq "an edit in access.log.1 fails" "$r" "1"
has "and names access.log.1" "$out" "bytes of access.log.1 changed"
cp "$T/log1.bak" "$L.1"
# Two rotations between seals: the older seals describe a file that is gone.
# (Different names: an identical line in the same second would match by content.)
pad; S get BETA >/dev/null; pad; S get GAMMA >/dev/null
rc "two rotations between seals fail verify" 1 S log verify
out="$(S log seal 2>&1)"; r=$?
eq "a seal still goes through" "$r" "0"
has "and says an earlier seal no longer matches" "$out" "no longer matches"
rc "an agent cannot restart the chain" 1 env FASTSECRETS_AGENT=1 "$FS" log seal --restart
yes "a person can" S log seal --restart
out="$(S log verify 2>&1)"; r=$?
eq "after a restart, verify passes" "$r" "0"
has "and says what it no longer checks" "$out" "before the restart"

# ---- an agent's set seals too; a refused push leaves no seal behind ----
FASTSECRETS_AGENT=1 S get ALPHA >/dev/null
n_before="$(wc -l <"$SEALS")"
printf 'v2' | FASTSECRETS_AGENT=1 "$FS" set NEWONE --scope all >/dev/null 2>&1
yes "an agent's set adds a seal" test "$(wc -l <"$SEALS")" -gt "$n_before"
state() { git -C "$FASTSECRETS_DIR" rev-parse HEAD; git -C "$FASTSECRETS_DIR" status --porcelain; shasum "$FASTSECRETS_DIR"/store/* "$SEALS"; }
before="$(state)"
S get ALPHA >/dev/null
printf '#!/bin/sh\nexit 1\n' >"$T/origin.git/hooks/pre-receive"; chmod +x "$T/origin.git/hooks/pre-receive"
rc "a refused push fails the set" 1 bash -c "printf v3 | '$FS' set NEWONE --scope all"
eq "and the seal went with the undo" "$(state)" "$before"
rc "a refused push fails log seal" 1 S log seal
eq "and leaves nothing behind" "$(state)" "$before"
yes "a load still succeeds when its seal cannot be pushed" S load
eq "and leaves nothing behind either" "$(state)" "$before"
rm -f "$T/origin.git/hooks/pre-receive"

# ---- the remote moves while load commits its seal ----
# The seal must not pull: that would move this checkout to ciphertext load never read,
# while last-sync recorded it as synced. A pre-commit hook pushes another clone's commit
# at that moment (env -i: hooks run with this repo's GIT_* variables set).
git clone -q "$T/origin.git" "$T/other" 2>/dev/null
printf '# moved\n' >>"$T/other/recipients/mac.txt"
git -C "$T/other" commit -qam "moved meanwhile"
printf '#!/bin/sh\n[ -e "%s/move-once" ] || exit 0\nrm -f "%s/move-once"\nenv -i PATH="%s" git -C "%s/other" push -q origin main\n' \
  "$T" "$T" "$PATH" "$T" >"$FASTSECRETS_DIR/.git/hooks/pre-commit"
chmod +x "$FASTSECRETS_DIR/.git/hooks/pre-commit"; touch "$T/move-once"
git -C "$FASTSECRETS_DIR" pull -q --ff-only
synced="$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)"
out="$(S load 2>&1)"; r=$?
eq "a load whose seal meets a moved remote still succeeds" "$r" "0"
has "and says the seal was undone" "$out" "could not push the access-log seal"
eq "it stays at the commit it loaded" "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" "$synced"
yes "and leaves nothing uncommitted" test -z "$(git -C "$FASTSECRETS_DIR" status --porcelain)"
no "the other machine's commit really landed" test "$(git -C "$T/origin.git" rev-parse main)" = "$synced"
eq "last-sync names the commit it loaded" "$(cut -d' ' -f2 "$T/state/last-sync")" "$(git -C "$FASTSECRETS_DIR" rev-parse --short HEAD)"
rm -f "$FASTSECRETS_DIR/.git/hooks/pre-commit"

# ---- load (the hourly sync) seals only what grew, and each machine its own file ----
yes "load seals after a pull" S load
yes "pushed" test "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" = "$(git -C "$T/origin.git" rev-parse main)"
head_before="$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)"
S load >/dev/null 2>&1
eq "a load with nothing new commits nothing" "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" "$head_before"
eq "its last line is unchanged for the sync log" "$(S load 2>&1 | tail -1 | cut -c1-9)" "verified "
S load --no-pull >/dev/null 2>&1
mk_server
as_server "$FS" get ALPHA >/dev/null
yes "the server's sync run succeeds" as_server "$FS" sync run
SID="$(cat "$T/server-state/machine-id")"
yes "the server has its own id" test "$SID" != "$ID"
yes "its seal reached the remote" git -C "$T/origin.git" cat-file -e "main:audit-seals/$SID.txt"
eq "and it wrote only its own file" "$(git -C "$T/origin.git" log -1 --name-only --format= main)" "audit-seals/$SID.txt"
yes "the server's log verifies" as_server "$FS" log verify

# ---- a seals file changed outside fastsecrets is never sealed on top of ----
# Otherwise an agent edits a sealed line and the seals, and the next set or hourly load
# publishes both, with no git command and no 'log seal --restart'. (An agent that runs
# git commit itself gets it into the next set's push: a documented limit. git add alone
# does not: a write commits only its own paths.)
S load >/dev/null 2>&1
yes "clean before the forgery" S log verify
cp "$SEALS" "$T/seals.bak"; cp "$L" "$T/log.bak"
pushed() { git -C "$T/origin.git" show "main:audit-seals/$ID.txt"; }
was="$(pushed)"
perl -pi -e 's/\tALPHA\t/\tALPHX\t/' "$L"
printf '2026-01-01T00:00:00Z restart\n' >>"$SEALS"
out="$(S log verify 2>&1)"; r=$?
eq "an appended local line fails verify" "$r" "1"
has "and is named as not on the remote" "$out" "1 seal line(s) here are not in the copy last fetched"
out="$(printf 'v5' | FASTSECRETS_AGENT=1 "$FS" set NEWONE --scope all 2>&1)"; r=$?
eq "an agent's set still goes through" "$r" "0"
has "without a seal, and says why" "$out" "is not as last pushed"
eq "and the forged seals were not pushed" "$(pushed)" "$was"
S load >/dev/null 2>&1
eq "nor by the hourly load" "$(pushed)" "$was"
rc "log seal refuses" 1 S log seal
eq "and pushes nothing" "$(pushed)" "$was"
# A rewritten (not appended) line is not published either.
cp "$T/seals.bak" "$SEALS"
perl -pi -e 's/ [0-9a-f]{64}$/ 0000000000000000000000000000000000000000000000000000000000000000/ if eof' "$SEALS"
printf 'v6' | FASTSECRETS_AGENT=1 "$FS" set NEWONE --scope all >/dev/null 2>&1
eq "a rewritten seal line is not pushed by a set" "$(pushed)" "$was"
# A local commit of the seals file (not pushed) is not published by a seal either.
cp "$T/seals.bak" "$SEALS"; printf '2026-01-01T00:00:00Z restart\n' >>"$SEALS"
git -C "$FASTSECRETS_DIR" commit -qm forged -- "audit-seals/$ID.txt"
rc "log seal refuses a local unpushed seals commit" 1 S log seal
eq "and pushes nothing" "$(pushed)" "$was"
git -C "$FASTSECRETS_DIR" reset -q --hard '@{upstream}'
cp "$T/log.bak" "$L"
yes "restored, it verifies" S log verify
yes "and seals again" S log seal
# A seal line left behind by an interrupted seal (killed between append and push):
# refused until put back, and the refusal names the command that does it.
S get BETA >/dev/null
perl -e 'use Digest::SHA; local $/; open F, "<", $ARGV[0]; my $b = <F>; printf "2026-01-01T00:00:00Z %d %s\n", length $b, Digest::SHA::sha256_hex($b)' "$L" >>"$SEALS"
out="$(S log seal 2>&1)"; r=$?
eq "a leftover seal line is refused" "$r" "1"
fix="$(printf '%s\n' "$out" | sed -n 's/^fastsecrets log seal: to put back the pushed copy: //p')"
has "with the command that puts it back" "$fix" "checkout '@{upstream}' -- audit-seals/$ID.txt"
eval "$fix"
yes "after it, sealing works" S log seal
yes "and verify passes" S log verify

# ---- the plain log is as before; a secret named seal is reachable ----
rc "log still shows entries" 0 S log -n 3
rc "log NAME as before" 0 S log ALPHA
rc "log -- seal shows a secret named seal" 0 S log -- seal
rc "log seal takes no NAME" 2 S log seal extra
rc "log verify takes no argument" 2 S log verify extra
finish
