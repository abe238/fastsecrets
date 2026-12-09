#!/bin/bash
# A store made by init, used from a machine whose git has core.autocrlf=true (plan D11).
# git changes line ends there as it checks files out: a clone's format file used to be
# "1\r\n" (every command refused it), small store files changed and did not open, and every
# write that changed a list git had written with CR LF was refused. init now commits a
# .gitattributes holding `* -text`, and git leaves the bytes of every store file alone.
. "$(dirname "$0")/lib.sh"

D() { git -C "$FASTSECRETS_DIR" "$@"; }
on_origin() { git -C "$T/origin.git" "$@"; }
# crs FILE: how many CR bytes FILE holds.
crs() { tr -cd '\r' <"$1" | wc -c | tr -d ' '; }
# rekey runs edit --reencrypt from the binary's own version folder.
cp "$BIN"/* "$T/prefix/libexec/fastsecrets/$(cat "$BIN/VERSION")/"

# ---- init commits .gitattributes ----
ME="$(S init --file 2>/dev/null)"
case "$ME" in age1pq1*) pass ;; *) fail "init printed no key" ;; esac
eq "init's .gitattributes holds * -text (and a comment)" "$(D show HEAD:.gitattributes 2>&1 | grep -v '^#')" "* -text"
eq "the first commit holds it beside the rest" "$(D ls-tree -r --name-only HEAD | tr '\n' ' ')" ".gitattributes .gitignore format recipients/all.txt "
eq "and nothing is left uncommitted" "$(D status --porcelain --untracked-files=all)" ""
yes "git reads it: no text attribute on a store file" test "$(D check-attr text -- store/all.env.age recipients/all.txt format)" \
  = "$(printf 'store/all.env.age: text: unset\nrecipients/all.txt: text: unset\nformat: text: unset')"
rc "init again: nothing to do" 0 S init --file
eq "and it changed nothing" "$(D log --format=%s | tr '\n' ';')" "fastsecrets init: all scope;"

# A prepared repository (no commit yet) with its own .gitattributes: refused, as before
# plan D11, and the file left as it is. A store without `* -text` is the one a
# core.autocrlf=true clone cannot read.
P="$T/prepared"; mkdir -p "$P"; git -C "$P" init -q
printf '*.md text\n' >"$P/.gitattributes"; cp "$P/.gitattributes" "$T/own-attrs"
out="$(env FASTSECRETS_DIR="$P" FASTSECRETS_KEY="$T/p.key" FASTSECRETS_STATE_DIR="$T/p-state" "$FS" init --file 2>&1)"; r=$?
eq "init on a prepared repository with its own .gitattributes: refused" "$r" "1"
has "as a folder init did not start" "$out" "already holds a store or other files"
yes "the file is as it was" cmp -s "$T/own-attrs" "$P/.gitattributes"
no "and nothing was committed" git -C "$P" rev-parse --verify -q HEAD
# The first commit holds init's own files and nothing else: a file staged in a prepared
# repository and then deleted from the folder (init refuses while it is there) used to go
# into that commit, plaintext and all.
P2="$T/prepared-staged"; mkdir -p "$P2"; git -C "$P2" init -q
printf 'not-a-real-token\n' >"$P2/creds.txt"; git -C "$P2" add creds.txt; rm -f "$P2/creds.txt"
rc "init on a prepared repository with a staged, deleted file" 0 \
  env FASTSECRETS_DIR="$P2" FASTSECRETS_KEY="$T/p2.key" FASTSECRETS_STATE_DIR="$T/p2-state" "$FS" init --file
eq "its first commit holds init's files only" "$(git -C "$P2" ls-tree -r --name-only HEAD | tr '\n' ' ')" ".gitattributes .gitignore format recipients/all.txt "
no "the staged file is not in it" git -C "$P2" cat-file -e HEAD:creds.txt
# A .gitattributes that is a link is never written through. A link to a file: the folder
# is not one init started (as before). A link to nothing: init goes on without the file.
for kind in file nothing; do
  L="$T/link-$kind"; mkdir -p "$L"; git -C "$L" init -q
  if [ "$kind" = file ]; then printf 'theirs\n' >"$T/target-$kind"; fi
  ln -s "$T/target-$kind" "$L/.gitattributes"
  out="$(env FASTSECRETS_DIR="$L" FASTSECRETS_KEY="$T/l-$kind.key" FASTSECRETS_STATE_DIR="$T/l-state" "$FS" init --file 2>&1)"; r=$?
  if [ "$kind" = file ]; then
    eq "a .gitattributes linked to a file: refused" "$r" "1"
    has "as a folder init did not start" "$out" "already holds a store or other files"
    eq "the link's target is as it was" "$(cat "$T/target-file")" "theirs"
  else
    eq "a .gitattributes linked to nothing: init goes on" "$r" "0"
    no "and does not write through it" test -e "$T/target-nothing"
    no "nor commit it" git -C "$L" cat-file -e HEAD:.gitattributes
  fi
  yes "the link is still a link ($kind)" test -L "$L/.gitattributes"
done

# ---- a second machine whose git has core.autocrlf=true ----
# This machine: the server's key on the list, a secret, then a recovery key and a scope with
# a list and no store file (rekey adds the recovery key to it: the binary's own commit).
SERVER="$(mk_key "$T/server.key")"; RK="$(mk_key "$T/recovery.key")"
printf '# server\n%s\n' "$SERVER" >>"$FASTSECRETS_DIR/recipients/all.txt"
printf 'alpha-value-1' | S set ALPHA >/dev/null 2>&1 || fail "setup: set ALPHA"
printf '%s\n' "$RK" >"$FASTSECRETS_DIR/recovery.pub"
printf '# me\n%s\n# server\n%s\n' "$ME" "$SERVER" >"$FASTSECRETS_DIR/recipients/aa.txt"
D add recovery.pub recipients/aa.txt; D commit -qm "recovery key, scope aa"
git init -q --bare "$T/origin.git"; D remote add origin "$T/origin.git"; D push -q -u origin main 2>/dev/null || fail "setup: push"
SV="$T/server/.fastsecrets/store"
git -c core.autocrlf=true clone -q "$T/origin.git" "$SV" 2>/dev/null || fail "setup: the clone"
git -C "$SV" config core.autocrlf true
same() { on_origin cat-file blob "main:$1" | cmp -s - "$SV/$1"; }
eq "that machine's git has core.autocrlf=true" "$(git -C "$SV" config core.autocrlf)" "true"
printf '1\n' >"$T/format.want"
yes "its format file is 1 and a newline" cmp -s "$T/format.want" "$SV/format"
eq "its lists have no CR" "$(crs "$SV/recipients/all.txt") $(crs "$SV/recipients/aa.txt")" "0 0"
for f in store/all.env.age recipients/all.txt recipients/aa.txt recovery.pub; do
  yes "its $f is the pushed bytes" same "$f"
done
eq "get reads the scope there" "$(as_server "$_FASTSECRETS_BIN" get ALPHA 2>/dev/null)" "alpha-value-1"
eq "and the bash get" "$(as_server "$FS" get ALPHA 2>/dev/null)" "alpha-value-1"

# set: the recovery key goes on the list (a list change), and it pushes.
was="$(on_origin rev-parse main)"
out="$(printf 'sa' | as_server "$FS" set SA 2>&1)"; r=$?
eq "set there exits 0" "$r" "0"
has "and puts the recovery key on the list" "$out" "the recovery key recorded in recovery.pub was added to recipients/all.txt"
has "and pushes" "$out" "pushed"
no "origin moved" test "$(on_origin rev-parse main)" = "$was"
eq "origin's list holds the recovery key" "$(on_origin show main:recipients/all.txt | grep -c -F "$RK")" "1"
on_origin cat-file blob main:store/all.env.age >"$T/all-1.age"
yes "this machine's key opens what it pushed" opens "$FASTSECRETS_KEY" "$T/all-1.age"

# Taking this machine off the list there, then edit --reencrypt: it pushes, and the removed
# key no longer opens the pushed file.
grep -v -F "$ME" "$SV/recipients/all.txt" >"$T/list" && cat "$T/list" >"$SV/recipients/all.txt"
eq "setup: this machine is off the list there" "$(grep -c -F "$ME" "$SV/recipients/all.txt")" "0"
was="$(on_origin rev-parse main)"
out="$(as_server "$FS" edit --reencrypt all 2>&1)"; r=$?
eq "edit --reencrypt there exits 0" "$r" "0"
has "and pushes" "$out" "pushed"
no "origin moved" test "$(on_origin rev-parse main)" = "$was"
eq "origin's list no longer holds the removed key" "$(on_origin show main:recipients/all.txt | grep -c -F "$ME")" "0"
on_origin cat-file blob main:store/all.env.age >"$T/all-2.age"
no "the removed key no longer opens origin's file" opens "$FASTSECRETS_KEY" "$T/all-2.age"
yes "the server's key does" opens "$T/server.key" "$T/all-2.age"

# rekey: the recovery key goes on aa's list (the binary's commit), all is re-encrypted.
was="$(on_origin rev-parse main)"
out="$(as_server "$FS" rekey 2>&1)"; r=$?
eq "rekey there exits 0" "$r" "0"
has "and adds the recovery key to aa, pushed" "$out" "fastsecrets rekey: added the recovery key to the recipients list of aa (pushed)"
hasnt "and changes no byte as git stages" "$out" "changed the bytes"
no "origin moved" test "$(on_origin rev-parse main)" = "$was"
eq "origin's aa list holds the recovery key" "$(on_origin show main:recipients/aa.txt | grep -c -F "$RK")" "1"
eq "that machine is at origin's commit" "$(git -C "$SV" rev-parse HEAD)" "$(on_origin rev-parse main)"
eq "and its checkout is clean" "$(git -C "$SV" status --porcelain)" ""
for f in format store/all.env.age recipients/all.txt recipients/aa.txt; do
  yes "after the pulls its $f is still the pushed bytes" same "$f"
done

# The control: the same clone of this store without the file gets git's CR LF, so the checks
# above are not passing because git converts nothing here.
git clone -q "$T/origin.git" "$T/ctl" 2>/dev/null; git -C "$T/ctl" rm -q .gitattributes; git -C "$T/ctl" commit -qm "no attribute file"
git -c core.autocrlf=true clone -q "$T/ctl" "$T/ctl-crlf" 2>/dev/null
eq "control: without the file the clone's format file has a CR" "$(crs "$T/ctl-crlf/format")" "1"
rc "and get refuses there" 1 env FASTSECRETS_DIR="$T/ctl-crlf" FASTSECRETS_KEY="$T/server.key" FASTSECRETS_STATE_DIR="$T/ctl-state" "$_FASTSECRETS_BIN" get ALPHA

finish
