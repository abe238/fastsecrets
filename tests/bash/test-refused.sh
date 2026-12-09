#!/bin/bash
# T3 for the bash side: a store that holds a file the reader refuses (tests/fixtures/bad:
# classic, mixed, unknown type, filler only, two fillers, over the limit, a passphrase
# file, and their armored forms), put in as an env file and as another scope's logins
# file. Every command that reads the store stops before it reads anything: exit 1, the
# line that names the file and the reason, nothing on standard output, no child started,
# and the store files, the git history (here and at the origin), the state folder and the
# stubs' log as they were. With no state, and with the state of an earlier good load.
. "$(dirname "$0")/lib.sh"
mk_store
printf 'pw-for-site-9' | S login set example.com --user alice >/dev/null 2>&1 || fail "setup: login set"
W="$BIN/_fastsecrets-export-write"
# An editor and a command that leave a mark if they are ever started.
printf '#!/bin/sh\n: >"%s/ran"\n' "$T" >"$T/mark"; chmod +x "$T/mark"

# What the store, its git history, the state folder and the stubs' log hold now. The lock
# file is not a store file: a command may create it before it looks at the store.
snap() {
  {
    (cd "$FASTSECRETS_DIR" && find . -path ./.git -prune -o -type f ! -name .edit.lock -print | LC_ALL=C sort | xargs cksum)
    git -C "$FASTSECRETS_DIR" log --all --format=%H; git -C "$FASTSECRETS_DIR" status --porcelain
    git -C "$T/origin.git" log --all --format=%H
    if [ -d "$FASTSECRETS_STATE_DIR" ]; then (cd "$FASTSECRETS_STATE_DIR" && find . -type f -print | LC_ALL=C sort | xargs cksum); fi
    cat "$T/stubs.log" 2>/dev/null
  } | cksum
}

# row DESC STDIN CMD...: CMD, with STDIN on its standard input, stops on the refused file.
# $line is the piece of its standard error that names the file and the reason.
row() {
  local d="$1" in="$2" before code; shift 2
  before="$(snap)"; rm -f "$T/ran"
  code=0; printf '%s' "$in" | "$@" >"$T/out" 2>"$T/err" || code=$?
  eq "$d: exit" "$code" "1"
  has "$d: the line" "$(cat "$T/err")" "$line"
  eq "$d: nothing on standard output" "$(wc -c <"$T/out" | tr -d ' ')" "0"
  [ ! -e "$T/ran" ] && pass || fail "$d: a child was started"
  eq "$d: nothing changed" "$(snap)" "$before"
}

# rows WHAT: every command that reads the store, against the refused file now in place.
rows() {
  local w="$1" before
  row "$w: list" "" S list
  row "$w: load" "" S load
  row "$w: login list" "" S login list
  row "$w: login get" "" S login get example.com
  row "$w: login set" "new-pw" S login set other.example
  row "$w: login rm" "" S login rm example.com
  row "$w: edit --reencrypt" "" S edit --reencrypt all
  row "$w: set" "new-value" S set NEWNAME --scope all
  row "$w: rm" "" S rm ALPHA --yes
  row "$w: rm --scope" "" S rm ALPHA --scope all --yes
  row "$w: purge" "" S purge
  row "$w: export" "" "$W" "$T/x.csv"
  [ ! -e "$T/x.csv" ] && pass || fail "$w: export wrote a file"
  row "$w: verify" "" S verify
  row "$w: get --copy, a good name" "" S get ALPHA --copy
  row "$w: run, a login" "" S run P=login:example.com -- "$T/mark"
  row "$w: run, a good name and a login" "" S run ALPHA P=login:example.com -- "$T/mark"
  # edit on a terminal (standard output and error are one stream there): the editor never
  # starts.
  before="$(snap)"; rm -f "$T/ran"
  out="$(E "$T/mark" all 2>&1)"; code=$?
  eq "$w: edit: exit" "$code" "1"
  has "$w: edit: the line" "$out" "$line"
  [ ! -e "$T/ran" ] && pass || fail "$w: edit: the editor was started"
  eq "$w: edit: nothing changed" "$(snap)" "$before"
}

n=0
for f in "$TESTS"/../fixtures/bad/*.age; do
  n=$((n+1))
  b="$(basename "$f" .age)"
  # The login above went to mac's logins file, so all.logins.age is free.
  for place in zz.env.age all.logins.age; do
    dest="$FASTSECRETS_DIR/store/$place"
    [ ! -e "$dest" ] || { fail "setup: store/$place is a file of the store"; continue; }
    for state in none loaded; do
      rm -rf "$FASTSECRETS_STATE_DIR"
      if [ "$state" = loaded ]; then
        rm -f "$dest"
        S load >/dev/null 2>&1 || fail "$b in $place: the good load before"
      fi
      cp "$f" "$dest"
      # The reason, as the binary's policy check gives it for this file.
      why="$(cd "$FASTSECRETS_DIR" && "$_FASTSECRETS_BIN" _check "store/$place")"; r=$?
      eq "$b in $place: _check refuses it" "$r" "4"
      case "$why" in "store/$place: refused: "?*) pass ;; *) fail "$b in $place: _check said: $why" ;; esac
      line=": not read: $why. Nothing is read from a store that holds a file this tool refuses"
      rows "$b in $place, state $state"
    done
    rm -f "$dest"
  done
done
eq "every bad file was tried" "$n" "17"

# The store is sound again: the commands read it as before.
eq "list reads the store again" "$(S list 2>/dev/null | grep -c ALPHA)" "1"
out="$(S verify 2>&1)"; r=$?
eq "verify passes again ($(printf '%s\n' "$out" | grep -E '^(problem|warning)' | head -3 | tr '\n' ';'))" "$r" "0"

# ---- a store file name outside printable ASCII ----------------------------------------
# U+009B (a C1 control some terminals take as the start of an escape) and U+202E (a bidi
# override) in the name of a store file that comes with a pull: list and verify name it,
# and its list, with a ? for each byte outside printable ASCII. A file the policy refuses
# too gets _check's line, cleaned the same way. The expected text is written out: this
# script runs in a UTF-8 locale, where a bash range would match by character.
stop="Nothing is read from a store that holds a file this tool refuses"
rule="not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name)"
bad1="$TESTS/../fixtures/bad/classic-x25519.age"
for i in 1 2; do
  case "$i" in
    1) n="$(printf 'x\302\23331m')"; shown='x??31m' ;;
    2) n="$(printf 'a\342\200\256b')"; shown='a???b' ;;
  esac
  for src in "$FASTSECRETS_DIR/store/mac.env.age" "$bad1"; do
    cp "$src" "$FASTSECRETS_DIR/store/$n.env.age"
    for c in list verify; do
      out="$(S "$c" 2>&1 >/dev/null)"; r=$?
      eq "$shown from ${src##*/}: $c stops" "$r" "1"
      has "$shown from ${src##*/}: $c names it" "$out" "fastsecrets $c: not read: store/$shown.env.age: refused: $rule. $stop; rename it and recipients/$shown.txt to a scope name with git mv"
      [ "$src" = "$bad1" ] && has "$shown from ${src##*/}: $c gives _check's line" "$out" "fastsecrets $c: not read: store/$shown.env.age: refused: entry type"
      case "$out" in *"$n"*) fail "$shown from ${src##*/}: $c: the name as it is reached the terminal" ;; *) pass ;; esac
    done
    rm -f "$FASTSECRETS_DIR/store/$n.env.age"
  done
done

# ---- a recipients list or recovery.pub the binary will not read (D2) ----------------
# A scope only the server reads, so that load asks whether this machine is in its list.
printf '# server\n%s\n' "$SERVER" >"$FASTSECRETS_DIR/recipients/srv.txt"
printf 'SRV=srv-value-1\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/srv.txt" "$FASTSECRETS_DIR/store/srv.env.age"
git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a scope for the server" && git -C "$FASTSECRETS_DIR" push -q origin main 2>/dev/null \
  || fail "setup: the server's scope"
yes "load skips the server's scope" S load
# A second store of this machine's own, from init, with nothing in it but its list.
I=(env FASTSECRETS_DIR="$T/i/store" FASTSECRETS_KEY="$T/i/key.txt" FASTSECRETS_STATE_DIR="$T/i/state")
yes "setup: init of a second store" "${I[@]}" "$FS" init --file
yes "init again: already set up" "${I[@]}" "$FS" init --file
cp -R "$FASTSECRETS_DIR/recipients" "$T/lists.keep"; cp "$T/i/store/recipients/all.txt" "$T/i-all.keep"
mv "$FASTSECRETS_DIR/recipients/mac.txt" "$T/mac.txt.away"  # so login reads all.txt for its default
for damage in list recovery; do
  if [ "$damage" = list ]; then
    for l in all srv; do printf 'age1notarecipient\n' >>"$FASTSECRETS_DIR/recipients/$l.txt"; done
    printf 'age1notarecipient\n' >>"$T/i/store/recipients/all.txt"
    want="recipients/srv.txt: line"; want_edit="recipients/all.txt: line"
  else
    printf 'not a recipient\n' >"$FASTSECRETS_DIR/recovery.pub"; printf 'not a recipient\n' >"$T/i/store/recovery.pub"
    want="recovery.pub is refused ("; want_edit="$want"
  fi
  before="$(snap)"
  out="$(S load 2>&1 >/dev/null)"; r=$?
  eq "$damage: load stops" "$r" "1"
  has "$damage: load says why" "$out" "fastsecrets load: $FASTSECRETS_DIR/$want"
  out="$(S edit --reencrypt all 2>&1 >/dev/null)"; r=$?
  eq "$damage: edit stops" "$r" "1"
  has "$damage: edit says why" "$out" "fastsecrets edit: $FASTSECRETS_DIR/$want_edit"
  out="$(S verify 2>/dev/null)"; r=$?
  # On Linux verify asks `crontab -l` whether the hourly job is installed: a read, which
  # the stub logs by name. That one line is allowed; nothing else may change.
  if [ "$(uname -s)" = Linux ]; then
    eq "$damage: verify asks crontab once" "$(tail -n 1 "$T/stubs.log" 2>/dev/null)" "crontab"
    sed -i '$d' "$T/stubs.log"
  fi
  eq "$damage: verify finds a problem" "$r" "1"
  if [ "$damage" = list ]; then
    has "$damage: verify names the list" "$out" "problem: recipients/srv.txt does not read: $FASTSECRETS_DIR/$want"
  else
    # recovery.pub once, not once for each list that reads through it.
    has "$damage: verify names recovery.pub" "$out" "problem: recovery.pub does not read: $FASTSECRETS_DIR/recovery.pub"
    hasnt "$damage: and no list for it" "$out" "problem: recipients/"
  fi
  has "$damage: and goes on" "$out" "fastsecrets verify: "
  out="$(printf 'pw' | S login set new.example 2>&1 >/dev/null)"; r=$?
  eq "$damage: login set has no default scope" "$r" "1"
  has "$damage: login says why" "$out" "no default scope here: recipients/all.txt does not read ($FASTSECRETS_DIR/$want_edit"
  eq "$damage: nothing changed" "$(snap)" "$before"
  ibefore="$(cd "$T/i" && find . -type f ! -name .edit.lock -print | LC_ALL=C sort | xargs cksum; git -C "$T/i/store" log --format=%H)"
  out="$("${I[@]}" "$FS" init --file 2>&1)"; r=$?
  eq "$damage: init does not take the store as its own" "$r" "1"
  has "$damage: init says so" "$out" "already holds a store or other files"
  eq "$damage: init changed nothing" "$(cd "$T/i" && find . -type f ! -name .edit.lock -print | LC_ALL=C sort | xargs cksum; git -C "$T/i/store" log --format=%H)" "$ibefore"
  rm -rf "$FASTSECRETS_DIR/recipients" "$FASTSECRETS_DIR/recovery.pub" "$T/i/store/recovery.pub"
  cp -R "$T/lists.keep" "$FASTSECRETS_DIR/recipients"; rm -f "$FASTSECRETS_DIR/recipients/mac.txt"
  cp "$T/i-all.keep" "$T/i/store/recipients/all.txt"
done
mv "$T/mac.txt.away" "$FASTSECRETS_DIR/recipients/mac.txt"
yes "the lists read again: load" S load

# ---- a format file that comes with a pull (plan D9) ---------------------------------
# Another machine pushes a format this version does not read. load, and edit at either of
# its pulls (before it reads anything, and after its commit, before its push), stop on it:
# exit 1 and the binary's line, nothing on standard output, the ciphertext and the state
# folder as they were, nothing pushed. A repair pushed the same way is read again.
git clone -q "$T/origin.git" "$T/fmt" 2>/dev/null || fail "setup: a second checkout"
cat >"$T/fmt-push" <<EOF
#!/bin/sh
# fmt-push BYTE: the second checkout pushes a format file holding BYTE and a newline.
unset GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE GIT_PREFIX
cd "$T/fmt" && git pull -q --rebase && printf '%s\n' "\$1" >format \
  && git commit -qm "format \$1" -- format && git push -q
EOF
chmod +x "$T/fmt-push"
want="fastsecrets: $FASTSECRETS_DIR/format is not one this version reads (a newer fastsecrets made it, or it is damaged)"
here() { cksum "$FASTSECRETS_DIR"/store/*.age; (cd "$FASTSECRETS_STATE_DIR" 2>/dev/null && find . -type f -print | LC_ALL=C sort | xargs cksum); }
base="$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)"
"$T/fmt-push" 2 >/dev/null 2>&1 || fail "setup: push format 2"
origin="$(git -C "$T/origin.git" rev-parse main)"
eq "setup: the format commit follows this checkout's" "$(git -C "$T/origin.git" rev-parse main~1)" "$base"
for c in load "edit --reencrypt all" "set FMT_NEW --scope all"; do
  # This checkout as it was before the push, so each command pulls the format in.
  git -C "$FASTSECRETS_DIR" reset -q --hard "$base"
  before="$(here)"
  # shellcheck disable=SC2086
  out="$(printf 'v' | S $c 2>&1 >"$T/out")"; r=$?
  eq "a pulled format 2 stops $c: exit" "$r" "1"
  has "$c: with the binary's line" "$out" "$want"
  eq "$c: nothing on standard output" "$(wc -c <"$T/out" | tr -d ' ')" "0"
  eq "$c: the ciphertext and the state folder as they were" "$(here)" "$before"
  eq "$c: the pull is done, nothing more" "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" "$origin"
  eq "$c: nothing pushed" "$(git -C "$T/origin.git" rev-parse main)" "$origin"
done
"$T/fmt-push" 1 >/dev/null 2>&1 || fail "setup: push format 1"
yes "a repaired format is read again: load" S load
# The second pull of edit: the format arrives while the edit runs (a commit hook pushes it
# from the other checkout), after this machine's commit and before its push.
printf '#!/bin/sh\n"%s" 2 >/dev/null 2>&1\nexit 0\n' "$T/fmt-push" >"$FASTSECRETS_DIR/.git/hooks/pre-commit"
chmod +x "$FASTSECRETS_DIR/.git/hooks/pre-commit"
# The state folder is left out here: the edit has logged its access by then. A name of its
# own, so that this set has a change to commit whatever the cases above did.
before="$(cksum "$FASTSECRETS_DIR"/store/*.age)"
out="$(printf 'w' | S set FMT_LATE --scope all 2>&1 >"$T/out")"; r=$?
rm -f "$FASTSECRETS_DIR/.git/hooks/pre-commit"
origin="$(git -C "$T/origin.git" rev-parse main)"
eq "a format 2 at the second pull stops set: exit" "$r" "1"
has "with the binary's line" "$out" "$want"
has "and the change undone" "$out" "the change was undone on this machine"
# Running it again would stop the same way: the last line says what to do instead.
eq "its last line says to update first" "$(printf '%s\n' "$out" | tail -n 1)" \
  "fastsecrets edit: the change was undone on this machine; nothing changed anywhere. The store now needs a newer fastsecrets: update it, then make the edit again."
eq "the format came from the other checkout" "$(git -C "$T/origin.git" log -1 --format=%s main)" "format 2"
eq "this machine's commit was not pushed" "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" "$origin"
eq "the ciphertext as it was" "$(cksum "$FASTSECRETS_DIR"/store/*.age)" "$before"
"$T/fmt-push" 1 >/dev/null 2>&1 || fail "setup: push format 1 again"
yes "read again after the repair: load" S load
no "and the stopped set is in no store file" S get FMT_LATE
finish
