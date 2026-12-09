#!/bin/bash
# The scope-name rule (B8): a scope name is one or more of a-z, 0-9, _ and -, not starting
# with -, and not a Windows device name (con, prn, aux, nul, com0-com9, lpt0-lpt9). Where
# case is ignored, Prod and prod are one file, and a store checked out there would lose a
# scope; a name passed on as an argument (rekey runs edit --reencrypt NAME) must not read
# as a flag.
#   - Every place a person names a scope refuses one that breaks the rule: exit 2, one
#     line, nothing on standard output, nothing changed.
#   - A store file whose scope part breaks it, added by hand, stops every command that
#     reads the store: exit 1, the line that names it, nothing changed.
#   - Lowercase scopes work as before.
# The binary's own reader (get, run) is tested in tests/scope_names.rs.
. "$(dirname "$0")/lib.sh"
mk_store
printf 'pw-for-site-9' | S login set example.com --user alice >/dev/null 2>&1 || fail "setup: login set"
W="$BIN/_fastsecrets-export-write"
printf '#!/bin/sh\n: >"%s/ran"\n' "$T" >"$T/mark"; chmod +x "$T/mark"

# What the store, its git history here and at the origin, and the state folder hold now.
# The lock file is not a store file: a command may create it before it looks.
snap() {
  {
    (cd "$FASTSECRETS_DIR" && find . -path ./.git -prune -o -type f ! -name .edit.lock -print | LC_ALL=C sort | xargs cksum)
    git -C "$FASTSECRETS_DIR" log --all --format=%H; git -C "$FASTSECRETS_DIR" status --porcelain
    git -C "$T/origin.git" log --all --format=%H
    if [ -d "$FASTSECRETS_STATE_DIR" ]; then (cd "$FASTSECRETS_STATE_DIR" && find . -type f -print | LC_ALL=C sort | xargs cksum); fi
  } | cksum
}

# row DESC WANT_EXIT NEEDLE STDIN CMD...: CMD, with STDIN on its standard input, exits
# WANT_EXIT with NEEDLE on standard error, nothing on standard output, nothing changed and
# no child started.
row() {
  local d="$1" want="$2" needle="$3" in="$4" before code; shift 4
  before="$(snap)"; rm -f "$T/ran"
  code=0; printf '%s' "$in" | "$@" >"$T/out" 2>"$T/err" || code=$?
  eq "$d: exit" "$code" "$want"
  has "$d: the line" "$(cat "$T/err")" "$needle"
  eq "$d: nothing on standard output" "$(wc -c <"$T/out" | tr -d ' ')" "0"
  [ ! -e "$T/ran" ] && pass || fail "$d: a child was started"
  eq "$d: nothing changed" "$(snap)" "$before"
}

# ---- a scope name a person types ----
for s in Prod CON Con con prn aux nul com1 lpt9 A 'a.b' 'a b' 'é'; do
  n="bad scope name '$s': a scope name is a-z, 0-9, _ and - only, not starting with -, and not a Windows device name such as con"
  row "edit $s" 2 "fastsecrets edit: $n" "" env EDITOR="$T/mark" "$FS" edit "$s"
  row "edit --reencrypt $s" 2 "fastsecrets edit: $n" "" S edit --reencrypt "$s"
  row "edit --reencrypt --logins $s" 2 "fastsecrets edit: $n" "" S edit --reencrypt --logins "$s"
  row "login set --scope $s" 2 "fastsecrets login: $n" "pw" S login set other.example --scope "$s"
  row "login list --scope $s" 2 "fastsecrets login: $n" "" S login list --scope "$s"
  row "login get --scope $s" 2 "fastsecrets login: $n" "" S login get example.com --scope "$s"
  row "login rm --scope $s" 2 "fastsecrets login: $n" "" S login rm example.com --scope "$s" --yes
  row "set --scope $s" 2 "fastsecrets set: $n" "v" S set NEWNAME --scope "$s"
  row "rm --scope $s" 2 "fastsecrets rm: $n" "" S rm ALPHA --scope "$s" --yes
  row "purge --scope $s" 2 "fastsecrets purge: $n" "" S purge --scope "$s"
  row "list --scope $s" 2 "fastsecrets list: $n" "" S list --scope "$s"
  row "export --scope $s" 2 "fastsecrets export: $n" "" S export "$T/x.csv" --scope "$s"
  row "export-write --scope $s" 2 "fastsecrets export: $n" "" "$W" "$T/x.csv" --scope "$s"
  [ ! -e "$T/x.csv" ] && pass || fail "export --scope $s wrote a file"
done
# A leading -: the other parsers take it for a missing name ("--scope needs a name", as
# before); the export writer's goes to the rule.
for s in -x --help; do
  row "export-write --scope $s" 2 "fastsecrets export: bad scope name '$s': a scope name is a-z, 0-9, _ and - only, not starting with -, and not a Windows device name such as con" "" "$W" "$T/x.csv" --scope "$s"
  [ ! -e "$T/x.csv" ] && pass || fail "export-write --scope $s wrote a file"
done
# init: the first scope's name, before anything is made.
for s in Prod CON lpt1 'a.b'; do
  n="bad scope name '$s': a scope name is a-z, 0-9, _ and - only, not starting with -, and not a Windows device name such as con"
  row "init --scope $s" 2 "fastsecrets init: $n" "" env FASTSECRETS_DIR="$T/i/store" FASTSECRETS_KEY="$T/i/key.txt" FASTSECRETS_STATE_DIR="$T/i/state" "$FS" init --file --scope "$s"
  [ ! -e "$T/i" ] && pass || fail "init --scope $s made $(find "$T/i" | head -3 | tr '\n' ' ')"
done
yes "init --scope prod-2 (lowercase, as before)" env FASTSECRETS_DIR="$T/i/store" FASTSECRETS_KEY="$T/i/key.txt" FASTSECRETS_STATE_DIR="$T/i/state" "$FS" init --file --scope prod-2
[ -f "$T/i/store/recipients/prod-2.txt" ] && pass || fail "init --scope prod-2 made no list"
# A control character in the name is shown as ?, never sent to the terminal.
row "edit, a name with an escape" 2 "bad scope name 'a?[31m'" "" S edit --reencrypt "$(printf 'a\033[31m')"

# ---- lowercase scopes, as before ----
yes "list --scope mac" S list --scope mac
has "list --scope mac lists mac" "$(S list --scope mac 2>/dev/null)" "GAMMA"
printf 'v-1' | S set LOWER_1 --scope mac >/dev/null 2>&1; eq "set --scope mac" "$?" "0"
eq "and it reads back" "$(S get LOWER_1 2>/dev/null)" "v-1"
yes "edit --reencrypt mac" S edit --reencrypt mac
yes "rm --scope mac" S rm LOWER_1 --scope mac --yes
yes "purge --scope all" S purge --scope all
yes "login list --scope mac" S login list --scope mac
yes "verify" S verify --offline

# ---- a store file whose scope part is not a scope name ----
for s in Prod CON -x; do
  cp "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/recipients/$s.txt"
  cp "$FASTSECRETS_DIR/store/mac.env.age" "$FASTSECRETS_DIR/store/$s.env.age"
  git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a scope named $s, by hand" || fail "setup: $s"
  # Its own way out: a rename, never a removal (the file holds secrets).
  line=": not read: store/$s.env.age: refused: not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name). Nothing is read from a store that holds a file this tool refuses; rename it and recipients/$s.txt to a scope name with git mv"
  row "$s: list" 1 "$line" "" S list
  hasnt "$s: list: never a removal" "$(cat "$T/err")" "remove"
  row "$s: load" 1 "$line" "" S load
  row "$s: login list" 1 "$line" "" S login list
  row "$s: login get" 1 "$line" "" S login get example.com
  row "$s: login set" 1 "$line" "new-pw" S login set other.example --scope mac
  row "$s: login rm" 1 "$line" "" S login rm example.com --yes
  row "$s: edit --reencrypt" 1 "$line" "" S edit --reencrypt mac
  row "$s: set" 1 "$line" "new-value" S set NEWNAME --scope mac
  row "$s: rm" 1 "$line" "" S rm ALPHA --yes
  row "$s: purge" 1 "$line" "" S purge
  row "$s: export" 1 "$line" "" "$W" "$T/x.csv"
  [ ! -e "$T/x.csv" ] && pass || fail "$s: export wrote a file"
  row "$s: verify" 1 "$line" "" S verify
  row "$s: get --copy" 1 "$line" "" S get ALPHA --copy
  row "$s: run, a login" 1 "$line" "" S run P=login:example.com -- "$T/mark"
  # As a logins file too.
  git -C "$FASTSECRETS_DIR" mv -f "store/$s.env.age" "store/$s.logins.age" && git -C "$FASTSECRETS_DIR" commit -qm "as a logins file"
  row "$s: list, a logins file" 1 "not read: store/$s.logins.age: refused: not a scope name" "" S list
  git -C "$FASTSECRETS_DIR" reset -q --hard HEAD~2
done
yes "the store reads again: list" S list
finish
