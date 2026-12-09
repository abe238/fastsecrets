#!/bin/bash
# The write path of fastsecrets-edit (set, login set, rekey): what a write commits, what
# its undo puts back, and what reaches the remote when another machine moves while it runs.
. "$(dirname "$0")/lib.sh"
mk_store
mk_server

D() { git -C "$FASTSECRETS_DIR" "$@"; }
staged() { D diff --cached --name-only | tr '\n' ' '; }
sum() { shasum -a 256 <"$1" | cut -d' ' -f1; }
on_origin() { git -C "$T/origin.git" "$@"; }

# ---- a write commits only its own paths ----
# A file the person staged by hand (here a plaintext note) is not the write's to publish:
# it stays out of the commit and off the remote, and stays staged, whether the write
# pushes or is undone.
printf 'NOTE=plain-note-not-a-secret\n' >"$FASTSECRETS_DIR/notes.txt"
D add notes.txt
out="$(printf 'v1' | S set OWNPATHS --scope mac 2>&1)"; r=$?
eq "a set with a file staged by hand succeeds" "$r" "0"
has "and pushes" "$out" "pushed"
eq "its commit holds only its own paths" "$(D show --name-only --format= HEAD | grep -v '^audit-seals/' | tr '\n' ' ')" "store/mac.env.age "
no "the staged file is not in the commit" D cat-file -e HEAD:notes.txt
no "nor on the remote" on_origin cat-file -e main:notes.txt
eq "and it is still staged" "$(staged)" "notes.txt "
# The undo of a commit (the push is refused).
head="$(D rev-parse HEAD)"; mac="$(sum "$FASTSECRETS_DIR/store/mac.env.age")"
printf '#!/bin/sh\nexit 1\n' >"$T/origin.git/hooks/pre-receive"; chmod +x "$T/origin.git/hooks/pre-receive"
out="$(printf 'v2' | S set UNDONE --scope mac 2>&1)"; r=$?
rm -f "$T/origin.git/hooks/pre-receive"
eq "a refused push fails the set" "$r" "1"
has "and undoes it" "$out" "nothing changed anywhere"
eq "the undo leaves HEAD where it was" "$(D rev-parse HEAD)" "$head"
eq "and the store file as it was" "$(sum "$FASTSECRETS_DIR/store/mac.env.age")" "$mac"
eq "and the file staged by hand still staged" "$(staged)" "notes.txt "
no "which never reached the remote" on_origin cat-file -e main:notes.txt
# The undo of a commit that was refused (a hook says no).
printf '#!/bin/sh\nexit 1\n' >"$FASTSECRETS_DIR/.git/hooks/commit-msg"; chmod +x "$FASTSECRETS_DIR/.git/hooks/commit-msg"
out="$(printf 'v3' | S set NOCOMMIT --scope mac 2>&1)"; r=$?
rm -f "$FASTSECRETS_DIR/.git/hooks/commit-msg"
eq "a refused commit fails the set" "$r" "1"
eq "and leaves the file staged by hand staged" "$(staged)" "notes.txt "
D rm -q --cached notes.txt; rm -f "$FASTSECRETS_DIR/notes.txt"
yes "setup: clean again" test -z "$(D status --porcelain)"

# ---- an undo puts back the bytes from before the run ----
# A valid change to a store file that is not committed yet (made by hand, or left by a run
# that stopped half way): an undone write leaves it as it found it, whether the commit or
# the push is refused. The undo used to check the file out from git, and the change was gone.
printf 'GAMMA=gamma-value-3\nDIRTY=uncommitted-but-valid\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/store/mac.env.age"
dirty="$(sum "$FASTSECRETS_DIR/store/mac.env.age")"; head="$(D rev-parse HEAD)"
eq "setup: the change is not committed" "$(D status --porcelain)" " M store/mac.env.age"
printf '#!/bin/sh\nexit 1\n' >"$FASTSECRETS_DIR/.git/hooks/commit-msg"; chmod +x "$FASTSECRETS_DIR/.git/hooks/commit-msg"
out="$(printf 'v' | S set EPS --scope mac 2>&1)"; r=$?
rm -f "$FASTSECRETS_DIR/.git/hooks/commit-msg"
eq "a refused commit fails the set" "$r" "1"
has "and says it was undone" "$out" "nothing changed anywhere"
eq "the change not committed is back, byte for byte" "$(sum "$FASTSECRETS_DIR/store/mac.env.age")" "$dirty"
eq "with the secret only it holds" "$(plain mac | grep -c '^DIRTY=')" "1"
eq "and git sees it as before" "$(D status --porcelain)" " M store/mac.env.age"
printf '#!/bin/sh\nexit 1\n' >"$T/origin.git/hooks/pre-receive"; chmod +x "$T/origin.git/hooks/pre-receive"
out="$(printf 'v' | S set EPS --scope mac 2>&1)"; r=$?
rm -f "$T/origin.git/hooks/pre-receive"
eq "a refused push fails the set" "$r" "1"
has "and says it was undone" "$out" "nothing changed anywhere"
eq "the change not committed is back after that undo too" "$(sum "$FASTSECRETS_DIR/store/mac.env.age")" "$dirty"
eq "and git sees it as before" "$(D status --porcelain)" " M store/mac.env.age"
eq "HEAD is where it was" "$(D rev-parse HEAD)" "$head"
# The undo's last line is true: when a file cannot be put back (here the store folder is
# made read-only by the hook that refuses the commit), it says so and never says that
# nothing changed.
printf '#!/bin/sh\nchmod a-w store\nexit 1\n' >"$FASTSECRETS_DIR/.git/hooks/commit-msg"; chmod +x "$FASTSECRETS_DIR/.git/hooks/commit-msg"
out="$(printf 'v' | S set EPS --scope mac 2>&1)"; r=$?
chmod u+w "$FASTSECRETS_DIR/store"; rm -f "$FASTSECRETS_DIR/.git/hooks/commit-msg"
eq "a refused commit with the store folder read-only fails the set" "$r" "1"
hasnt "and never says nothing changed" "$out" "nothing changed anywhere"
has "it names the file it could not put back" "$out" "could not put store/mac.env.age back as it was"
D checkout -q -- store/mac.env.age
yes "setup: clean again" test -z "$(D status --porcelain)"

# ---- a write that fails while the scope is rewritten stops the command ----
# _fastsecrets-apply writes the changed plain text to a new file, which then replaces the
# scope's. A write to that file that fails (a full disk) must stop the command and leave
# the scope as it was; the short file used to be installed, encrypted and pushed with exit
# 0. The full disk is stood in for by two stand-ins first on PATH, with no disk filled:
# chmod notes the new file's name when apply makes it private, and cat, when apply reads
# the value file, makes that new file read-only first. Every write to it after that fails.
FW="$T/failwrite"; mkdir -p "$FW"
real_chmod="$(command -v chmod)"; real_cat="$(command -v cat)"
cat >"$FW/chmod" <<SH
#!/bin/sh
case "\$1:\$2" in 600:*.new) printf '%s\n' "\$2" >"$T/apply-new" ;; esac
exec "$real_chmod" "\$@"
SH
cat >"$FW/cat" <<SH
#!/bin/sh
if [ "\$#" = 1 ] && [ "\$1" = "\${_FASTSECRETS_VALFILE:-}" ] && [ -s "$T/apply-new" ]; then
  "$real_chmod" 400 "\$("$real_cat" "$T/apply-new")"
fi
exec "$real_cat" "\$@"
SH
chmod +x "$FW/chmod" "$FW/cat"
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/ws.txt"
printf 'WS_ONE=one\nWS_TWO=two\nWS_THREE=three\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/ws.txt" "$FASTSECRETS_DIR/store/ws.env.age"
D add recipients/ws.txt store/ws.env.age; D commit -qm "scope ws"; D push -q 2>/dev/null
for l in site-a site-b site-c; do printf 'pw-%s' "$l" | S login set "$l" --scope ws --user u >/dev/null 2>&1; done
eq "setup: three logins" "$(plain ws logins | grep -c '^site-')" "3"
ws_state() { D rev-parse HEAD; D status --porcelain; sum "$FASTSECRETS_DIR/store/ws.env.age"; sum "$FASTSECRETS_DIR/store/ws.logins.age"; }
before="$(ws_state)"
# set: the second of three secrets. The first is written; the line for the second and
# the third fail.
rm -f "$T/apply-new"
out="$(printf 'new-two' | PATH="$FW:$PATH" "$FS" set WS_TWO --scope ws 2>&1)"; r=$?
yes "setup: the stand-ins ran" test -s "$T/apply-new"
eq "a write that fails while the scope is rewritten fails the set" "$r" "1"
has "and says so" "$out" "fastsecrets set: could not write the changed scope"
eq "the scope, the checkout and HEAD are as they were" "$(ws_state)" "$before"
eq "all three secrets are there" "$(plain ws | grep -c '^WS_')" "3"
eq "and nothing was pushed" "$(on_origin rev-parse main)" "$(D rev-parse HEAD)"
# login set: the second of three logins. Its line goes in (cat had the file open before it
# was made read-only); the newline after it and the third login fail.
rm -f "$T/apply-new"
out="$(printf 'new-pw' | PATH="$FW:$PATH" "$FS" login set site-b --scope ws 2>&1)"; r=$?
yes "setup: the stand-ins ran" test -s "$T/apply-new"
eq "a write that fails fails a login set" "$r" "1"
has "and says so" "$out" "fastsecrets login set: could not write the changed scope"
eq "the scope, the checkout and HEAD are as they were" "$(ws_state)" "$before"
eq "all three logins are there" "$(plain ws logins | grep -c '^site-')" "3"
# The rename that installs the new file, in the login branch: apply run as edit runs it,
# with the folder made read-only when the value is read (the new file is written, the
# rename fails). It used to exit 0 after a failed rename, and edit saw no change.
AP="$T/apply"; mkdir -p "$AP"
printf 'site-a\tu\tpw-a\thttps://a.invalid\tn\n' >"$AP/plain"; cp "$AP/plain" "$AP/plain.was"
printf 'site-b\tu\tpw-b\thttps://b.invalid\tn' >"$AP/line"
cat >"$FW/cat" <<SH
#!/bin/sh
if [ "\$#" = 1 ] && [ "\$1" = "\${_FASTSECRETS_VALFILE:-}" ]; then "$real_chmod" a-w "\$(dirname "\$1")"; fi
exec "$real_cat" "\$@"
SH
PATH="$FW:$PATH" _FASTSECRETS_OP=login-set _FASTSECRETS_NAME=site-b _FASTSECRETS_VALFILE="$AP/line" \
  /bin/bash "$BIN/_fastsecrets-apply" "$AP/plain" >/dev/null 2>&1; r=$?
"$real_chmod" u+w "$AP"
eq "a rename that fails fails apply" "$r" "1"
yes "and the plain text is as it was" cmp -s "$AP/plain" "$AP/plain.was"
# A write that fails after the new file is open (ulimit -f 0: the open works, every write
# fails). bash 3.2 keeps a line it could not write and writes it with the next thing it
# writes: the message about the failure must not carry a value (dummy values here).
for op in set login-set; do
  if [ "$op" = set ]; then
    printf 'K1=dummy-value-1\nK2=dummy-value-2\n' >"$AP/plain"; printf 'dummy-value-3' >"$AP/val"; n=K3
  else
    printf 'site-a\tu\tdummy-pw-a\thttps://a.invalid\tn\n' >"$AP/plain"
    printf 'site-b\tu\tdummy-pw-b\thttps://b.invalid\tn' >"$AP/val"; n=site-b
  fi
  cp "$AP/plain" "$AP/plain.was"
  # Its standard error is a pipe: a file would be under the same limit.
  { (trap '' XFSZ; ulimit -f 0
     _FASTSECRETS_OP="$op" _FASTSECRETS_NAME="$n" _FASTSECRETS_VALFILE="$AP/val" exec /bin/bash "$BIN/_fastsecrets-apply" "$AP/plain") \
      2>&1 >/dev/null; echo "$?" >"$AP/rc"; } | cat >"$AP/err"
  r="$(cat "$AP/rc")"
  eq "$op: a write that fails after the open fails apply" "$r" "1"
  yes "$op: the plain text is as it was" cmp -s "$AP/plain" "$AP/plain.was"
  no "$op: no new file is left" test -e "$AP/plain.new"
  has "$op: it says so" "$(cat "$AP/err")" "could not write the changed scope"
  no "$op: and its message carries no value" grep -q 'dummy-' "$AP/err"
done
rm -rf "$FW" "$AP"

# ---- nothing ends the run between the rename and the commit ----
# git add refused (another git holds the index lock), in a store with no remote: the set
# fails, says why and that it was undone, and the store file is as it was. It used to stop
# with git's status and the store file rewritten, not committed.
D remote rename origin away
mac="$(sum "$FASTSECRETS_DIR/store/mac.env.age")"
: >"$FASTSECRETS_DIR/.git/index.lock"
out="$(printf 'v' | S set LOCKED --scope mac 2>&1)"; r=$?
rm -f "$FASTSECRETS_DIR/.git/index.lock"
D remote rename away origin
eq "a git add that fails fails the set" "$r" "1"
has "and says so" "$out" "fastsecrets edit: git add failed (see above)"
has "and that it was undone" "$out" "nothing changed anywhere"
eq "the store file is as it was" "$(sum "$FASTSECRETS_DIR/store/mac.env.age")" "$mac"
yes "and nothing is left to commit" test -z "$(D status --porcelain)"
# Standard error a pipe whose reader has gone (a harness that stopped reading, `| head`):
# the set finishes and pushes, or undoes; it never stops with the store file rewritten. It
# used to die of SIGPIPE (141) at its first line after the rename.
# dead_stderr_set NAME SCOPE: that set; its exit code in $r. Standard output goes to
# $T/ep.out: bash 3.2 keeps a message it could not write in its buffer and writes it with
# the next thing it writes anywhere (a file, a $(...) the run compares, standard output).
dead_stderr_set() {
  rm -f "$T/ep"; mkfifo "$T/ep"
  ( exec 9<"$T/ep" ) &
  ( printf 'v' | S set "$1" --scope "$2" 2>"$T/ep" >"$T/ep.out"; echo "$?" >"$T/ep.rc" )
  wait
  r="$(cat "$T/ep.rc")"
}
# Every line of this machine's access log is a record of six tab-separated fields.
log_ok() { awk -F'\t' 'NF != 6 { bad = 1 } END { exit bad }' "$FASTSECRETS_STATE_DIR/access.log"; }
dead_stderr_set EPIPE1 mac
case "$r" in 0|1) ended=ok ;; *) ended="$r" ;; esac
eq "with standard error a closed pipe, the set ends with 0 or 1, not a signal" "$ended" "ok"
yes "nothing is left uncommitted" test -z "$(D status --porcelain)"
eq "local and remote agree" "$(D rev-parse HEAD)" "$(on_origin rev-parse main)"
if [ "$r" = 0 ]; then eq "and the value it pushed is served" "$(S get EPIPE1)" "v"; else no "and the value it undid is not served" S get EPIPE1; fi
eq "nothing it could not write turns up on standard output" "$(cat "$T/ep.out")" ""
yes "or in the access log" log_ok
# The same with the push refused: the undo runs with standard error gone, and takes the
# commit back. A message it could not write used to land in the $(...) that finds this
# run's commit, and the commit stayed, unpushed.
head="$(D rev-parse HEAD)"; all="$(sum "$FASTSECRETS_DIR/store/all.env.age")"
printf '#!/bin/sh\nexit 1\n' >"$T/origin.git/hooks/pre-receive"; chmod +x "$T/origin.git/hooks/pre-receive"
dead_stderr_set EPIPE2 all
rm -f "$T/origin.git/hooks/pre-receive"
eq "with standard error gone, a refused push fails the set" "$r" "1"
eq "and its commit is undone" "$(D rev-parse HEAD)" "$head"
eq "the store file is as it was" "$(sum "$FASTSECRETS_DIR/store/all.env.age")" "$all"
yes "nothing is left to commit" test -z "$(D status --porcelain)"
eq "nothing turns up on standard output" "$(cat "$T/ep.out")" ""
yes "or in the access log" log_ok

# ---- a list change that arrives after the commit stops the push ----
# Another machine takes the server off a list between this run's commit and its pull (a
# post-commit hook stands in for it, once, at a commit of SCOPE). The file this run wrote
# is encrypted to the list as it was, so it must not be pushed: the key taken off would
# still open it.
# off_list_after_commit SCOPE: arm that hook. The other machine's list for SCOPE is this
# machine's key alone.
off_list_after_commit() {
  cat >"$FASTSECRETS_DIR/.git/hooks/post-commit" <<H
#!/bin/sh
[ -e "$T/hook-armed" ] || exit 0
case "\$(git log -1 --format=%s)" in "fastsecrets edit: update $1 scope"*) ;; *) exit 0 ;; esac
rm -f "$T/hook-armed"
unset \$(git rev-parse --local-env-vars)
cd "$T/server/.fastsecrets/store" && git pull -q && printf '# me\n%s\n' "$ME" >recipients/$1.txt \
  && git commit -qam "another machine takes the server off $1" && git push -q
H
  chmod +x "$FASTSECRETS_DIR/.git/hooks/post-commit"; : >"$T/hook-armed"
}
# The list is not touched by this run (no recovery key to add): the file is encrypted to
# the list as it was read.
was="$(on_origin rev-parse main:store/all.env.age)"
off_list_after_commit all
out="$(printf 'v' | S set ADDED --scope all 2>&1)"; r=$?
no "setup: the hook ran" test -e "$T/hook-armed"
eq "a list change pulled after the commit fails the set" "$r" "1"
has "and says why" "$out" "fastsecrets edit: recipients/all.txt changed on another machine while this edit ran; run it again"
has "and that it was undone" "$out" "nothing changed anywhere"
eq "the other machine's commit is the remote's newest" "$(on_origin log -1 --format=%s main)" "another machine takes the server off all"
eq "this run pushed no store file" "$(on_origin rev-parse main:store/all.env.age)" "$was"
eq "local and remote agree" "$(D rev-parse HEAD)" "$(on_origin rev-parse main)"
yes "nothing is left to commit" test -z "$(D status --porcelain)"
out="$(printf 'v2' | S set ADDED --scope all 2>&1)"; r=$?
eq "the retry pushes" "$r" "0"
on_origin show main:store/all.env.age >"$T/pushed.age"
no "the key taken off cannot open what the retry pushed" opens "$T/server.key" "$T/pushed.age"
yes "this machine can" opens "$FASTSECRETS_KEY" "$T/pushed.age"

# The same through rekey (it runs the helpers next to the binary): the scope comes out
# failed, never moved.
cp "$BIN"/* "$T/prefix/libexec/fastsecrets/$(cat "$BIN/VERSION")/"
printf '# me\n%s\n# server\n%s\n' "$ME" "$SERVER" >"$FASTSECRETS_DIR/recipients/three.txt"
printf 'THREE=three-value\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/three.txt" "$FASTSECRETS_DIR/store/three.env.age"
D add recipients/three.txt store/three.env.age; D commit -qm "scope three"; D push -q 2>/dev/null
was="$(on_origin rev-parse main:store/three.env.age)"
off_list_after_commit three
out="$(S rekey 2>&1)"; r=$?
no "setup: the hook ran" test -e "$T/hook-armed"
eq "rekey with a list change pulled after a scope's commit exits 1" "$r" "1"
has "that scope comes out failed" "$out" "fastsecrets rekey: scope three: failed (exit 1)"
hasnt "never moved" "$out" "fastsecrets rekey: scope three: moved"
has "the others move" "$out" "fastsecrets rekey: scope mac: moved"
eq "its file was not pushed" "$(on_origin rev-parse main:store/three.env.age)" "$was"
eq "local and remote agree" "$(D rev-parse HEAD)" "$(on_origin rev-parse main)"

# The list pulled after the commit as a link to a FIFO, with no recovery key recorded (then
# nothing else reads the list after that pull). The comparison with the list the file was
# encrypted to used to open the FIFO and wait there for good, with signals ignored and the
# lock held. A list that is a link, or not a regular file, counts as changed.
# link_list_after_commit SCOPE TARGET: arm a hook as off_list_after_commit does; the other
# machine's list for SCOPE becomes a link to TARGET.
link_list_after_commit() {
  cat >"$FASTSECRETS_DIR/.git/hooks/post-commit" <<H
#!/bin/sh
[ -e "$T/hook-armed" ] || exit 0
case "\$(git log -1 --format=%s)" in "fastsecrets edit: update $1 scope"*) ;; *) exit 0 ;; esac
rm -f "$T/hook-armed"
unset \$(git rev-parse --local-env-vars)
cd "$T/server/.fastsecrets/store" && git pull -q && rm -f recipients/$1.txt && ln -s "$2" recipients/$1.txt \
  && git add recipients/$1.txt && git commit -qm "another machine makes the $1 list a link" && git push -q
H
  chmod +x "$FASTSECRETS_DIR/.git/hooks/post-commit"; : >"$T/hook-armed"
}
# bounded_set OUT SCOPE NAME: printf v | set NAME --scope SCOPE in the background, output to
# OUT; its exit in $r, and hung=1 when it was still running after 15 s. A hang is ended by
# opening FIFO for writing (bounded too), then by KILL, so it fails the case, never the suite.
bounded_set() {
  local p i
  printf 'v' | S set "$3" --scope "$2" >"$1" 2>&1 & p=$!
  i=0; while kill -0 "$p" 2>/dev/null && [ "$i" -lt 150 ]; do sleep 0.1; i=$((i+1)); done
  hung=0
  if kill -0 "$p" 2>/dev/null; then
    hung=1
    perl -e 'alarm 5; open(my $f, ">", $ARGV[0]) and close $f' "$FIFO"
    i=0; while kill -0 "$p" 2>/dev/null && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i+1)); done
    kill -KILL "$p" 2>/dev/null
  fi
  wait "$p"; r=$?
}
FIFO="$T/list-fifo"; mkfifo "$FIFO"
no "setup: no recovery key is recorded" test -e "$FASTSECRETS_DIR/recovery.pub"
was="$(on_origin rev-parse main:store/mac.env.age)"; mac="$(sum "$FASTSECRETS_DIR/store/mac.env.age")"
link_list_after_commit mac "$FIFO"
bounded_set "$T/fl.out" mac FIFOLIST
no "setup: the hook ran" test -e "$T/hook-armed"
eq "a list pulled after the commit as a link to a FIFO does not hang the write" "$hung" "0"
eq "it fails the set" "$r" "1"
has "and says the list changed" "$(cat "$T/fl.out")" "fastsecrets edit: recipients/mac.txt changed on another machine while this edit ran; run it again"
has "and that it was undone" "$(cat "$T/fl.out")" "nothing changed anywhere"
eq "the other machine's commit is the remote's newest" "$(on_origin log -1 --format=%s main)" "another machine makes the mac list a link"
eq "this run pushed no store file" "$(on_origin rev-parse main:store/mac.env.age)" "$was"
eq "the store file is as it was" "$(sum "$FASTSECRETS_DIR/store/mac.env.age")" "$mac"
eq "local and remote agree" "$(D rev-parse HEAD)" "$(on_origin rev-parse main)"
no "the lock is free" lock_busy
rm -f "$FASTSECRETS_DIR/.git/hooks/post-commit"
# The list a file again, on both sides.
git -C "$T/server/.fastsecrets/store" pull -q 2>/dev/null
rm -f "$T/server/.fastsecrets/store/recipients/mac.txt"; printf '# me\n%s\n' "$ME" >"$T/server/.fastsecrets/store/recipients/mac.txt"
git -C "$T/server/.fastsecrets/store" add recipients/mac.txt; git -C "$T/server/.fastsecrets/store" commit -qm "mac list a file again"
git -C "$T/server/.fastsecrets/store" push -q 2>/dev/null; D pull -q 2>/dev/null
yes "setup: the mac list is a file again" test -f "$FASTSECRETS_DIR/recipients/mac.txt"
no "not a link" test -L "$FASTSECRETS_DIR/recipients/mac.txt"
yes "setup: clean again" test -z "$(D status --porcelain)"

# The recovery key added by this run: the list this run installed is the one the file is
# encrypted to, so a write that adds it and meets no change pushes, and one that meets a
# change does not. A recovery key is recorded, and a scope whose list has the server at
# the top (the other machine's change is then away from the lines a run adds at the end,
# and the pull's rebase is clean).
printf '# server\n%s\n# me\n%s\n' "$SERVER" "$ME" >"$FASTSECRETS_DIR/recipients/two.txt"
printf 'TWO=two-value\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/two.txt" "$FASTSECRETS_DIR/store/two.env.age"
RK="$(mk_key "$T/recovery.key")"
printf '%s\n' "$RK" >"$FASTSECRETS_DIR/recovery.pub"
D add recovery.pub recipients/two.txt store/two.env.age; D commit -qm "recovery key and scope two"; D push -q 2>/dev/null
out="$(printf 'v' | S set WITHKEY --scope mac 2>&1)"; r=$?
eq "a set that adds the recovery key and meets no change pushes" "$r" "0"
has "it added the key" "$out" "was added to recipients/mac.txt"
has "and pushed" "$out" "pushed"
was="$(on_origin rev-parse main:store/two.env.age)"
off_list_after_commit two
out="$(printf 'v' | S set ADDEDTWO --scope two 2>&1)"; r=$?
no "setup: the hook ran" test -e "$T/hook-armed"
eq "with the key added, a list change pulled after the commit fails the set" "$r" "1"
has "and says why" "$out" "fastsecrets edit: recipients/two.txt changed on another machine while this edit ran; run it again"
eq "the other machine's commit is the remote's newest" "$(on_origin log -1 --format=%s main)" "another machine takes the server off two"
eq "this run pushed no store file" "$(on_origin rev-parse main:store/two.env.age)" "$was"
out="$(printf 'v2' | S set ADDEDTWO --scope two 2>&1)"; r=$?
eq "the retry pushes" "$r" "0"
on_origin show main:store/two.env.age >"$T/pushed.age"
no "the key taken off cannot open what the retry pushed" opens "$T/server.key" "$T/pushed.age"
yes "the recovery key can" opens "$T/recovery.key" "$T/pushed.age"
eq "local and remote agree" "$(D rev-parse HEAD)" "$(on_origin rev-parse main)"
yes "nothing is left to commit" test -z "$(D status --porcelain)"
rm -f "$FASTSECRETS_DIR/.git/hooks/post-commit"
# The undo puts back the list this run installed only while it still holds what this run
# put there. A list made a link to a FIFO before the undo (here by a commit-msg hook that
# then refuses the commit; a pull cannot, as its rebase stops on this run's own change to
# the list) used to be opened by that comparison, which waited there for good.
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/ul.txt"
D add recipients/ul.txt; D commit -qm "scope ul"; D push -q 2>/dev/null
cat >"$FASTSECRETS_DIR/.git/hooks/commit-msg" <<H
#!/bin/sh
rm -f recipients/ul.txt && ln -s "$FIFO" recipients/ul.txt
exit 1
H
chmod +x "$FASTSECRETS_DIR/.git/hooks/commit-msg"
was="$(on_origin rev-parse main)"
bounded_set "$T/ul.out" ul ULIST
rm -f "$FASTSECRETS_DIR/.git/hooks/commit-msg"
eq "a list made a link to a FIFO before the undo does not hang it" "$hung" "0"
eq "it fails the set" "$r" "1"
has "the undo leaves that list as it is" "$(cat "$T/ul.out")" "fastsecrets edit: recipients/ul.txt changed after this run added the recovery key to it; it was left as it is"
eq "nothing was pushed" "$(on_origin rev-parse main)" "$was"
no "no store file is left" test -e "$FASTSECRETS_DIR/store/ul.env.age"
yes "the link is still a link" test -L "$FASTSECRETS_DIR/recipients/ul.txt"
no "the lock is free" lock_busy
rm -f "$FASTSECRETS_DIR/recipients/ul.txt"; D checkout -q -- recipients/ul.txt
yes "setup: clean again" test -z "$(D status --porcelain)"

# ---- a link (or a folder) a pull puts at a staging name is never written through ----
# edit stages the store file at store/<scope>.<kind>.age.new and the list at
# recipients/<scope>.txt.new, by those fixed names, on the way in and in its undo. Another
# machine can push either name as a link to a file outside the store: the copy used to
# write the ciphertext (or the list) into that file, and the rename installed the link as
# the scope, pushed with exit 0. The recovery key is recorded (above), so a set in a scope
# whose list lacks it stages the list too.
SV="$T/server/.fastsecrets/store"
sv() { git -C "$SV" "$@"; }
outside() { printf 'outside line 1\noutside line 2\n' >"$T/outside.txt"; printf 'outside list\n' >"$T/outside2.txt"; }
# The store file's staging name, on the way in.
outside; o1="$(sum "$T/outside.txt")"
sv pull -q 2>/dev/null
ln -s "$T/outside.txt" "$SV/store/mac.env.age.new"
sv add store/mac.env.age.new; sv commit -qm "another machine: a link at a staging name"; sv push -q 2>/dev/null
out="$(printf 'st1' | S set STAGE1 --scope mac 2>&1)"; r=$?
eq "a set with a link pulled at store/mac.env.age.new succeeds" "$r" "0"
has "and pushes" "$out" "pushed"
eq "the file the link names is untouched" "$(sum "$T/outside.txt")" "$o1"
no "the scope is not a link" test -L "$FASTSECRETS_DIR/store/mac.env.age"
eq "on the remote either" "$(on_origin ls-tree main store/mac.env.age | cut -c1-6)" "100644"
eq "and its value is served" "$(S get STAGE1)" "st1"
eq "the pulled link is gone from this checkout only" "$(D status --porcelain)" " D store/mac.env.age.new"
D checkout -q -- store/mac.env.age.new
sv pull -q 2>/dev/null; sv rm -q store/mac.env.age.new; sv commit -qm "another machine: link removed"; sv push -q 2>/dev/null
D pull -q 2>/dev/null
yes "setup: clean again" test -z "$(D status --porcelain)"
# The list's staging name, on the way in (a new scope whose list lacks the recovery key).
outside; o2="$(sum "$T/outside2.txt")"
sv pull -q 2>/dev/null
printf '# me\n%s\n' "$ME" >"$SV/recipients/sl.txt"
ln -s "$T/outside2.txt" "$SV/recipients/sl.txt.new"
sv add recipients/sl.txt recipients/sl.txt.new; sv commit -qm "another machine: scope sl, a link at a staging name"; sv push -q 2>/dev/null
D pull -q 2>/dev/null  # a new scope's list must be here before the set
out="$(printf 'sl1' | S set SL1 --scope sl 2>&1)"; r=$?
eq "a set with a link pulled at recipients/sl.txt.new succeeds" "$r" "0"
has "it added the recovery key" "$out" "was added to recipients/sl.txt"
has "and pushes" "$out" "pushed"
eq "the file the link names is untouched" "$(sum "$T/outside2.txt")" "$o2"
no "the list is not a link" test -L "$FASTSECRETS_DIR/recipients/sl.txt"
eq "on the remote either" "$(on_origin ls-tree main recipients/sl.txt | cut -c1-6)" "100644"
has "and the remote's list holds the recovery key" "$(on_origin show main:recipients/sl.txt)" "$RK"
D checkout -q -- recipients/sl.txt.new
sv pull -q 2>/dev/null; sv rm -q recipients/sl.txt.new; sv commit -qm "another machine: link removed"; sv push -q 2>/dev/null
D pull -q 2>/dev/null
yes "setup: clean again" test -z "$(D status --porcelain)"
# A folder at the staging name: rm -f cannot take it away. The set stops before anything is
# written, names the path, and pushes nothing.
sv pull -q 2>/dev/null
mkdir "$SV/store/mac.env.age.new"; printf 'x\n' >"$SV/store/mac.env.age.new/f"
sv add store/mac.env.age.new; sv commit -qm "another machine: a folder at a staging name"; sv push -q 2>/dev/null
was="$(on_origin rev-parse main)"; D pull -q 2>/dev/null; mac="$(sum "$FASTSECRETS_DIR/store/mac.env.age")"
out="$(printf 'f1' | S set FOLDER1 --scope mac 2>&1)"; r=$?
eq "a set with a folder pulled at store/mac.env.age.new fails" "$r" "1"
has "and names it" "$out" "fastsecrets edit: store/mac.env.age.new is in the way"
hasnt "with no message from rm" "$out" "rm:"
eq "the store file is as it was" "$(sum "$FASTSECRETS_DIR/store/mac.env.age")" "$mac"
eq "nothing was pushed" "$(on_origin rev-parse main)" "$was"
eq "nothing was written into the folder" "$(ls -A "$FASTSECRETS_DIR/store/mac.env.age.new" | tr '\n' ' ')" "f "
yes "nothing is left to commit" test -z "$(D status --porcelain)"
sv pull -q 2>/dev/null; sv rm -rq store/mac.env.age.new; sv commit -qm "another machine: folder removed"; sv push -q 2>/dev/null
D pull -q 2>/dev/null
# The scope's own name pulled as a link to a folder outside the store: it reads as no file
# (a new scope), and the rename used to move the new file into that folder, exit 0.
mkdir "$T/outside-dir"
sv pull -q 2>/dev/null
rm "$SV/store/mac.env.age"; ln -s "$T/outside-dir" "$SV/store/mac.env.age"
sv add -A store; sv commit -qm "another machine: the scope as a link to a folder"; sv push -q 2>/dev/null
sc="$(sv rev-parse HEAD)"; was="$(on_origin rev-parse main)"
out="$(printf 'd1' | S set LINKDIR1 --scope mac 2>&1)"; r=$?
eq "a set with the scope pulled as a link to a folder fails" "$r" "1"
has "and names it" "$out" "fastsecrets edit: store/mac.env.age is a link or not a regular file; nothing was written"
eq "nothing is written in the folder" "$(ls -A "$T/outside-dir" | tr '\n' ' ')" ""
eq "nothing was pushed" "$(on_origin rev-parse main)" "$was"
sv pull -q 2>/dev/null; sv revert --no-edit "$sc" >/dev/null; sv push -q 2>/dev/null
D pull -q 2>/dev/null
yes "setup: clean again" test -z "$(D status --porcelain)"
# The undo reuses both names. The links arrive with the pull after the commit (another
# machine pushes them then, through a post-commit hook, once), and the remote refuses this
# run's push, so the undo puts the store file and the list back through the staging names.
# staging_after_commit SCOPE STORE-ITEM: arm both. STORE-ITEM is link or folder (at the store
# file's staging name); the list's staging name is always a link to outside2.txt.
staging_after_commit() {
  local mk="ln -s '$T/outside.txt' store/$1.env.age.new"
  [ "$2" = folder ] && mk="mkdir store/$1.env.age.new && echo x >store/$1.env.age.new/f"
  cat >"$FASTSECRETS_DIR/.git/hooks/post-commit" <<H
#!/bin/sh
[ -e "$T/hook-armed" ] || exit 0
case "\$(git log -1 --format=%s)" in "fastsecrets edit: update $1 scope"*) ;; *) exit 0 ;; esac
rm -f "$T/hook-armed"
unset \$(git rev-parse --local-env-vars)
cd "$SV" && git pull -q && $mk && ln -s '$T/outside2.txt' recipients/$1.txt.new \
  && git add store recipients && git commit -qm "another machine: staging names" && git push -q
H
  cat >"$T/origin.git/hooks/pre-receive" <<H
#!/bin/sh
while read -r old new ref; do
  case "\$(git log -1 --format=%s "\$new")" in "fastsecrets edit: update $1 scope"*) echo "refused for the test" >&2; exit 1 ;; esac
done
exit 0
H
  chmod +x "$FASTSECRETS_DIR/.git/hooks/post-commit" "$T/origin.git/hooks/pre-receive"; : >"$T/hook-armed"
}
# undone_back SCOPE: put the checkout and the remote back as they were before the case.
undone_back() {
  rm -f "$FASTSECRETS_DIR/.git/hooks/post-commit" "$T/origin.git/hooks/pre-receive" "$T/hook-armed"
  D checkout -q -- "store/$1.env.age" "store/$1.env.age.new" "recipients/$1.txt.new" 2>/dev/null
  sv pull -q 2>/dev/null; sv rm -rq "store/$1.env.age.new" "recipients/$1.txt.new"
  sv commit -qm "another machine: staging names removed"; sv push -q 2>/dev/null
  D pull -q 2>/dev/null
}
# Scope sn: its list lacks the recovery key, so the set installs a list; its file (made with
# a copy of the list that holds the key, as _encrypt requires) exists, so the undo puts it back.
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/sn.txt"
mkdir -p "$T/snl"; printf '# me\n%s\n%s\n' "$ME" "$RK" >"$T/snl/sn.txt"
printf 'SN=sn-value\n' | "$_FASTSECRETS_BIN" _encrypt "$T/snl/sn.txt" "$FASTSECRETS_DIR/store/sn.env.age"
D add recipients/sn.txt store/sn.env.age; D commit -qm "scope sn"; D push -q 2>/dev/null
sn="$(sum "$FASTSECRETS_DIR/store/sn.env.age")"; snl="$(sum "$FASTSECRETS_DIR/recipients/sn.txt")"
outside; o1="$(sum "$T/outside.txt")"; o2="$(sum "$T/outside2.txt")"
staging_after_commit sn link
out="$(printf 'u1' | S set UNDO1 --scope sn 2>&1)"; r=$?
no "setup: the hook ran" test -e "$T/hook-armed"
eq "a refused push with links pulled at both staging names fails the set" "$r" "1"
has "and undoes it" "$out" "nothing changed anywhere"
eq "the file the store link names is untouched" "$(sum "$T/outside.txt")" "$o1"
eq "the file the list link names is untouched" "$(sum "$T/outside2.txt")" "$o2"
no "the store file is not a link" test -L "$FASTSECRETS_DIR/store/sn.env.age"
eq "and is as it was" "$(sum "$FASTSECRETS_DIR/store/sn.env.age")" "$sn"
no "the list is not a link" test -L "$FASTSECRETS_DIR/recipients/sn.txt"
eq "and is as it was" "$(sum "$FASTSECRETS_DIR/recipients/sn.txt")" "$snl"
undone_back sn
yes "setup: clean again" test -z "$(D status --porcelain)"
# The same with a folder at the store file's staging name: that file cannot be put back,
# and the undo says so and still puts the list back.
outside; o2="$(sum "$T/outside2.txt")"
staging_after_commit sn folder
out="$(printf 'u2' | S set UNDO2 --scope sn 2>&1)"; r=$?
no "setup: the hook ran" test -e "$T/hook-armed"
eq "a refused push with a folder at the staging name fails the set" "$r" "1"
has "it names the file it could not put back" "$out" "could not put store/sn.env.age back as it was"
hasnt "and never says nothing changed" "$out" "nothing changed anywhere"
hasnt "with no message from rm" "$out" "rm:"
eq "the file the list link names is untouched" "$(sum "$T/outside2.txt")" "$o2"
eq "the list is put back" "$(sum "$FASTSECRETS_DIR/recipients/sn.txt")" "$snl"
undone_back sn
yes "setup: clean again" test -z "$(D status --porcelain)"

# ---- a list git will not take stops the write ----
# A new scope's list covered by an ignore rule: git add refuses it. The store file used to be
# committed and pushed without its list ("pushed", exit 0), and no other machine could
# write to the scope or re-encrypt it.
printf 'recipients/ign.txt\n' >>"$FASTSECRETS_DIR/.git/info/exclude"
cp "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/recipients/ign.txt"
was="$(on_origin rev-parse main)"
out="$(printf 'i1' | S set IGN1 --scope ign 2>&1)"; r=$?
eq "a set whose list git will not take fails" "$r" "1"
has "and names the list" "$out" "fastsecrets edit: git add failed for recipients/ign.txt"
has "git's own message stays" "$out" "ignored by one of your"
has "and it was undone" "$out" "nothing changed anywhere"
eq "nothing was pushed" "$(on_origin rev-parse main)" "$was"
no "no store file is left" test -e "$FASTSECRETS_DIR/store/ign.env.age"
yes "nothing is left to commit" test -z "$(D status --porcelain)"
grep -v '^recipients/ign.txt$' "$FASTSECRETS_DIR/.git/info/exclude" >"$T/exclude"; cp "$T/exclude" "$FASTSECRETS_DIR/.git/info/exclude"
rm -f "$FASTSECRETS_DIR/recipients/ign.txt"

# ---- a seals file or folder a pull turns into a link is never written through ----
# The seal rides in the write's commit, appended to audit-seals/<machine id>.txt by a fixed
# name; the remote knows the id from earlier seals. A link there, or audit-seals itself a
# link to a folder outside the store: no seal is written, and the write goes on as with
# any other seal that cannot be written.
id="$(cat "$FASTSECRETS_STATE_DIR/machine-id")"
yes "setup: this machine has a seals file" test -f "$FASTSECRETS_DIR/audit-seals/$id.txt"
printf 'outside seal file\n' >"$T/outside-seal.txt"; os="$(sum "$T/outside-seal.txt")"
sv pull -q 2>/dev/null
rm "$SV/audit-seals/$id.txt"; ln -s "$T/outside-seal.txt" "$SV/audit-seals/$id.txt"
sv add -A audit-seals; sv commit -qm "another machine: the seals file as a link"; sv push -q 2>/dev/null
sc="$(sv rev-parse HEAD)"
out="$(printf 's1' | S set SEAL1 --scope mac 2>&1)"; r=$?
eq "a set with the seals file pulled as a link succeeds" "$r" "0"
has "and pushes" "$out" "pushed"
has "it says no seal was written" "$out" "no seal written"
eq "the file the link names is untouched" "$(sum "$T/outside-seal.txt")" "$os"
yes "the seals file is still a link" test -L "$FASTSECRETS_DIR/audit-seals/$id.txt"
eq "and the commit holds no seal" "$(D show --name-only --format= HEAD | grep -c '^audit-seals/')" "0"
out="$(S log seal 2>&1)"; r=$?
eq "log seal with the seals file a link fails" "$r" "1"
has "and says no seal was written" "$out" "no seal written"
hasnt "never that the remote moved" "$out" "if the remote moved"
eq "the file the link names is untouched" "$(sum "$T/outside-seal.txt")" "$os"
sv pull -q 2>/dev/null; sv revert --no-edit "$sc" >/dev/null; sv push -q 2>/dev/null
D pull -q 2>/dev/null
yes "setup: the seals file is a file again" test -f "$FASTSECRETS_DIR/audit-seals/$id.txt"
no "not a link" test -L "$FASTSECRETS_DIR/audit-seals/$id.txt"
mkdir "$T/outside-seals"
sv pull -q 2>/dev/null
sv rm -rq audit-seals; ln -s "$T/outside-seals" "$SV/audit-seals"
sv add audit-seals; sv commit -qm "another machine: audit-seals as a link"; sv push -q 2>/dev/null
sc="$(sv rev-parse HEAD)"
out="$(printf 's2' | S set SEAL2 --scope mac 2>&1)"; r=$?
eq "a set with audit-seals pulled as a link to a folder succeeds" "$r" "0"
has "and pushes" "$out" "pushed"
has "it says no seal was written" "$out" "no seal written"
eq "nothing is written in the folder the link names" "$(ls -A "$T/outside-seals" | tr '\n' ' ')" ""
yes "audit-seals is still a link" test -L "$FASTSECRETS_DIR/audit-seals"
sv pull -q 2>/dev/null; sv revert --no-edit "$sc" >/dev/null; sv push -q 2>/dev/null
D pull -q 2>/dev/null
yes "setup: clean again" test -z "$(D status --porcelain)"

# ---- a list that a pull turns into a link is refused, never read through ----
# The list is a plain file when the write starts; the pull makes it a link to a FIFO. The
# write reads the list through the binary after the pull, which refuses a link: it must
# stop there, never open the FIFO (that would hang with the lock held).
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/lk.txt"
D add recipients/lk.txt; D commit -qm "scope lk"; D push -q 2>/dev/null
printf 'lk' | S set LK_ONE --scope lk >/dev/null 2>&1
yes "setup: scope lk" test -f "$FASTSECRETS_DIR/store/lk.env.age"
SV="$T/server/.fastsecrets/store"
git -C "$SV" pull -q 2>/dev/null
mkfifo "$T/lk-fifo"
rm "$SV/recipients/lk.txt"; ln -s "$T/lk-fifo" "$SV/recipients/lk.txt"
git -C "$SV" add recipients/lk.txt; git -C "$SV" commit -qm "lk list as a link"; git -C "$SV" push -q 2>/dev/null
head="$(D rev-parse HEAD)"; was="$(on_origin rev-parse main)"
printf 'lk2' | S set LK_TWO --scope lk >"$T/lk.out" 2>&1 & p=$!
i=0; while kill -0 "$p" 2>/dev/null && [ "$i" -lt 150 ]; do sleep 0.1; i=$((i+1)); done
hung=0
if kill -0 "$p" 2>/dev/null; then
  hung=1; pkill -TERM -f "$BIN/fastsecrets-edit" 2>/dev/null; : >"$T/lk-fifo"
fi
wait "$p"; r=$?
eq "a list pulled as a link does not hang the write" "$hung" "0"
eq "it fails the set" "$r" "1"
has "and names the list" "$(cat "$T/lk.out")" "cannot read the recipients file"
eq "nothing was pushed" "$(on_origin rev-parse main)" "$was"
yes "the link is still a link" test -L "$FASTSECRETS_DIR/recipients/lk.txt"

# ---- git stores the bytes the write checked, or nothing is committed ----
# A text attribute on .age files (here in a .gitattributes a pull brings) makes git add turn
# each CR LF pair in the ciphertext into LF. The write used to say "pushed", exit 0, and the
# file at the remote opened nowhere. A 1 MB value makes a ciphertext that holds such a pair
# all but certain (the chance of none is about e^-15).
printf '# me\n%s\n# recovery\n%s\n' "$ME" "$RK" >"$FASTSECRETS_DIR/recipients/ga.txt"
D add recipients/ga.txt; D commit -qm "scope ga"; D push -q 2>/dev/null
git -C "$SV" pull -q 2>/dev/null
printf '*.age text\n' >"$SV/.gitattributes"
git -C "$SV" add .gitattributes; git -C "$SV" commit -qm "another machine: a text attribute on .age files"; git -C "$SV" push -q 2>/dev/null
was="$(on_origin rev-parse main)"
perl -e 'print "x" x 1000000' | S set GA_BIG --scope ga >"$T/ga.out" 2>&1; r=$?
eq "a set whose file git changes as it stages it fails" "$r" "1"
has "and names the file" "$(cat "$T/ga.out")" "fastsecrets edit: git changed the bytes of store/ga.env.age as it staged it (a .gitattributes rule or core.autocrlf?); nothing was committed"
has "and that it was undone" "$(cat "$T/ga.out")" "nothing changed anywhere"
hasnt "it never says pushed" "$(cat "$T/ga.out")" "pushed."
eq "nothing was pushed" "$(on_origin rev-parse main)" "$was"
eq "this machine is at the remote's commit" "$(D rev-parse HEAD)" "$was"
no "no store file is left" test -e "$FASTSECRETS_DIR/store/ga.env.age"
eq "nothing is staged" "$(staged)" ""
git -C "$SV" pull -q 2>/dev/null; git -C "$SV" rm -q .gitattributes
git -C "$SV" commit -qm "another machine: no attribute"; git -C "$SV" push -q 2>/dev/null
out="$(printf 'g' | S set GA_SMALL --scope ga 2>&1)"; r=$?
eq "with the attribute gone the set pushes" "$r" "0"
on_origin show main:store/ga.env.age >"$T/ga.age"
yes "and what it pushed opens" opens "$FASTSECRETS_KEY" "$T/ga.age"

finish
