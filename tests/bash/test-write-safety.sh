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

finish
