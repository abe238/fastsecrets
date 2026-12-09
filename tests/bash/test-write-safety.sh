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

finish
