#!/bin/bash
# verify: clean on a sound store, and each failure it exists to catch makes it fail.
. "$(dirname "$0")/lib.sh"
mk_store
printf 'pw' | S login set site.example --user u >/dev/null 2>&1
V() { S verify "$@" 2>&1; }

out="$(V)"; r=$?
eq "a sound store passes" "$r" "0"
has "it counts what is readable" "$out" "3 secrets and 1 logins readable; 0 problem(s)"
has "it sees the remote is in step" "$out" "in step with the remote"
has "it sees this machine can push" "$out" "can push"
has "it warns that no recovery key is enrolled" "$out" "no recovery key"
has "it warns that the sync is not installed" "$out" "hourly sync is not installed"
rc "an unknown option is a usage error" 2 S verify --nope
# No recovery key recorded and no chip key: one warning for the store, not one per scope.
has "the recovery warning is one for the store" "$out" "warning: the store has no recovery key: if every machine that reads a scope is lost, so is the scope (fastsecrets recovery init)"
eq "and the only line about a recovery key" "$(printf '%s\n' "$out" | grep -c 'recovery key')" "1"

# ---- macOS: Time Machine and FileVault ----
# The default stand-ins fail (lib.sh): each question is one "could not check" warning.
if is_mac; then
  has "Time Machine: could not check" "$out" "warning: could not check whether Time Machine backs up the key file $FASTSECRETS_KEY (tmutil isexcluded)"
  has "FileVault: could not check" "$out" "warning: could not check whether FileVault is on (fdesetup status)"
fi
# answers TM FV: stand-ins for tmutil and fdesetup, first on PATH, that print TM and FV.
mkdir -p "$T/ans"
answers() {
  printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$1" >"$T/ans/tmutil"
  printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$2" >"$T/ans/fdesetup"
  chmod +x "$T/ans/tmutil" "$T/ans/fdesetup"
}
VA() { PATH="$T/ans:$PATH" S verify --offline 2>&1; }
if is_mac; then
  answers "[Excluded]    $FASTSECRETS_KEY" "FileVault is On."
  out="$(VA)"; r=$?
  has "the key file outside Time Machine, no recovery key: a warning" "$out" "warning: Time Machine does not back up the key file $FASTSECRETS_KEY and there is no recovery key: if this Mac is lost, so is every scope it alone reads (fastsecrets recovery init)"
  eq "a warning only" "$r" "0"
  hasnt "FileVault on: nothing to say" "$out" "FileVault"
  answers "[Included]    $FASTSECRETS_KEY" "FileVault is Off."
  out="$(VA)"; r=$?
  has "FileVault off: a warning" "$out" "warning: FileVault is off: "
  eq "a warning only, again" "$r" "0"
  hasnt "the key file in Time Machine: nothing to say" "$out" "Time Machine"
  answers "Excluded?" "FileVault might be on"
  out="$(VA)"
  has "an answer it does not know (tmutil): could not check" "$out" "warning: could not check whether Time Machine backs up"
  has "an answer it does not know (fdesetup): could not check" "$out" "warning: could not check whether FileVault is on"
fi
# Off a Mac (uname says Linux here), no macOS line at all, whatever the stand-ins say.
mkdir -p "$T/linux"; printf '#!/bin/sh\necho Linux\n' >"$T/linux/uname"; chmod +x "$T/linux/uname"
answers "[Excluded]    $FASTSECRETS_KEY" "FileVault is Off."
out="$(PATH="$T/linux:$T/ans:$PATH" S verify --offline 2>&1)"
for w in "Time Machine" "FileVault" "could not check"; do hasnt "uname Linux: no '$w' line" "$out" "$w"; done
has "uname Linux: verify still ran to the end" "$out" "fastsecrets verify: "

# Each of these must turn a pass into a failure, and be named.
expect_problem() {  # DESC NEEDLE
  local out r
  out="$(V --offline)"; r=$?
  eq "$1: verify fails" "$r" "1"
  has "$1: it is named" "$out" "$2"
}
restore() {
  git -C "$FASTSECRETS_DIR" checkout -q -- .
  git -C "$FASTSECRETS_DIR" clean -fdq
}

# A recipients list that was edited and never applied (a revocation that did not happen).
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/all.txt"
expect_problem "recipients edited, never re-encrypted" "is encrypted to 2"
restore

chmod 644 "$FASTSECRETS_KEY"; expect_problem "a readable key file" "must be readable only by you"; chmod 600 "$FASTSECRETS_KEY"
# A key file this tool cannot read: named once, and each store file still gets its line.
cp "$FASTSECRETS_KEY" "$T/key.keep"; printf 'not a key\n' >"$FASTSECRETS_KEY"
out="$(V --offline)"
has "an unusable key is named" "$out" "cannot derive a public key"
eq "each store file still gets its line" "$(printf '%s\n' "$out" | grep -c '^ok: store/.*: not for this machine$')" "3"
cp "$T/key.keep" "$FASTSECRETS_KEY"; chmod 600 "$FASTSECRETS_KEY"
printf 'LEAK=1\n' >"$FASTSECRETS_DIR/store/all.env"; expect_problem "a plaintext file in the store" "unexpected file in the store"; restore
cp "$FASTSECRETS_KEY" "$FASTSECRETS_DIR/oops.txt"; expect_problem "a private key inside the store folder" "private age key is inside"; restore
# The post-quantum key age-keygen 1.4.0 makes by default, whatever age this machine has (built at
# run time so no key-shaped text is in the repository).
printf 'AGE-SECRET-KEY-PQ-1%s\n' "$(printf 'Q%.0s' $(seq 1 1900))" >"$FASTSECRETS_DIR/oops-pq.txt"
expect_problem "a post-quantum private key inside the store folder" "private age key is inside"; restore
# A file name with a control byte (one can come with a pull): named with ? for the byte;
# no escape byte reaches the terminal.
E="$(printf 'e\033[31m')"
esc_problem() {  # DESC NEEDLE
  local out r
  out="$(V --offline)"; r=$?
  eq "$1: verify fails" "$r" "1"
  has "$1: it is named" "$out" "$2"
  case "$out" in *$'\033'*) fail "$1: an escape byte reached the output" ;; *) pass ;; esac
}
printf 'LEAK=1\n' >"$FASTSECRETS_DIR/store/$E"
esc_problem "a store file named with an escape" "problem: unexpected file in the store: store/e?[31m (plain text"; restore
printf 'LEAK=1\n' >"$FASTSECRETS_DIR/store/$E.env"
esc_problem "a plaintext file named with an escape" "problem: plaintext file inside the store folder: $FASTSECRETS_DIR/store/e?[31m.env"; restore
cp "$FASTSECRETS_KEY" "$FASTSECRETS_DIR/$E.txt"
esc_problem "a private key in a file named with an escape" "problem: a private age key is inside the store folder: $FASTSECRETS_DIR/e?[31m.txt"; restore
# The same three with U+009B and U+202E in the name: a ? for each byte outside printable
# ASCII, and the name as it is never reaches the output. Written out: this script runs in
# a UTF-8 locale.
for i in 1 2; do
  case "$i" in
    1) N="$(printf 'x\302\23331m')"; shown='x??31m' ;;
    2) N="$(printf 'a\342\200\256b')"; shown='a???b' ;;
  esac
  for w in unexpected plaintext key; do
    case "$w" in
      unexpected) printf 'LEAK=1\n' >"$FASTSECRETS_DIR/store/$N"; want="problem: unexpected file in the store: store/$shown (plain text" ;;
      plaintext) printf 'LEAK=1\n' >"$FASTSECRETS_DIR/store/$N.env"; want="problem: plaintext file inside the store folder: $FASTSECRETS_DIR/store/$shown.env" ;;
      key) cp "$FASTSECRETS_KEY" "$FASTSECRETS_DIR/$N.txt"; want="problem: a private age key is inside the store folder: $FASTSECRETS_DIR/$shown.txt" ;;
    esac
    out="$(V --offline)"; r=$?
    eq "$w named $shown: verify fails" "$r" "1"
    has "$w named $shown: it is named" "$out" "$want"
    case "$out" in *"$N"*) fail "$w named $shown: the name as it is reached the output" ;; *) pass ;; esac
    restore
  done
done
# The store's own folder is the person's path: it keeps its letters (only control bytes
# become ?), and the name inside it is cleaned as above.
CAFE="$T/caf$(printf '\303\251')"
mv "$FASTSECRETS_DIR" "$CAFE"
N="$(printf 'x\302\23331m')"
printf 'LEAK=1\n' >"$CAFE/store/$N.env"; cp "$FASTSECRETS_KEY" "$CAFE/$N.txt"
out="$(FASTSECRETS_DIR="$CAFE" V --offline)"; r=$?
eq "a store at a path with a letter outside ASCII: verify fails" "$r" "1"
has "the plaintext file is named under the path as it is" "$out" "problem: plaintext file inside the store folder: $CAFE/store/x??31m.env"
has "the private key is named under the path as it is" "$out" "problem: a private age key is inside the store folder: $CAFE/x??31m.txt"
rm -f "$CAFE/store/$N.env" "$CAFE/$N.txt"
mv "$CAFE" "$FASTSECRETS_DIR"
rm -f "$FASTSECRETS_DIR/.edit.lock"; mkdir "$FASTSECRETS_DIR/.edit.lock"; expect_problem "a version 1 lock directory" "left by version 1"; rmdir "$FASTSECRETS_DIR/.edit.lock"; restore
plain mac >"$T/m"; printf 'ALPHA=dup\n' >>"$T/m"; "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/store/mac.env.age" <"$T/m"
expect_problem "a name in two scopes" "defined in both"; restore
printf 'not a key value line\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/store/mac.env.age"
expect_problem "a malformed store" "malformed line"; restore
printf 'garbage' >"$FASTSECRETS_DIR/store/all.env.age"; expect_problem "a corrupt ciphertext" "store/all.env.age cannot be read"; restore

# A file this machine's key does not open (result 3): skipped when the scope's list does
# not hold this machine, a problem when it does. Each file has as many entries as its list
# has keys, so only the rule for result 3 speaks. Committed, so nothing is uncommitted.
THIRD="$(mk_key "$T/third.key")"
printf '# server\n%s\n' "$SERVER" >"$FASTSECRETS_DIR/recipients/srv.txt"
printf 'S=1\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/srv.txt" "$FASTSECRETS_DIR/store/srv.env.age"
git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a scope for the server alone"
out="$(V --offline)"; r=$?
eq "a scope this machine is not in: verify passes" "$r" "0"
has "and its file is skipped" "$out" "ok: store/srv.env.age: not for this machine"
mkdir -p "$T/other-list"; printf '# server\n%s\n# third\n%s\n' "$SERVER" "$THIRD" >"$T/other-list/two.txt"
printf '# me\n%s\n# server\n%s\n' "$ME" "$SERVER" >"$FASTSECRETS_DIR/recipients/two.txt"
printf 'T=1\n' | "$_FASTSECRETS_BIN" _encrypt "$T/other-list/two.txt" "$FASTSECRETS_DIR/store/two.env.age"
git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a scope whose file this machine cannot open"
out="$(V --offline)"; r=$?
eq "a scope this machine is in and cannot open: verify fails" "$r" "1"
has "and it is named" "$out" "problem: this machine is in recipients/two.txt but cannot decrypt store/two.env.age: run 'fastsecrets edit --reencrypt two' on a machine that can"
git -C "$FASTSECRETS_DIR" reset -q --hard HEAD~2

# A script that others can write is a way in. Checked on a copy of the scripts.
cp -R "$BIN" "$T/bincopy"; chmod 775 "$T/bincopy/fastsecrets-get"
out="$("$T/bincopy/fastsecrets-verify" --offline 2>&1)"; r=$?
eq "a script others can write: verify fails" "$r" "1"
has "a script others can write: it is named" "$out" "writable by group or others"

# An uncommitted change to the store.
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/new.txt"
printf 'X=1\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/new.txt" "$FASTSECRETS_DIR/store/new.env.age"
has "uncommitted store files are named" "$(V --offline)" "uncommitted changes"
restore

# An edit that was committed and never pushed.
plain mac >"$T/m"; printf 'LOCAL=only\n' >>"$T/m"; "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/store/mac.env.age" <"$T/m"
git -C "$FASTSECRETS_DIR" commit -qam "never pushed"
out="$(V)"; r=$?
eq "an unpushed commit: verify fails" "$r" "1"
has "an unpushed commit: it is named" "$out" "never pushed"
git -C "$FASTSECRETS_DIR" push -q 2>/dev/null

# A machine that is behind the remote.
mk_server
as_server "$FS" load >/dev/null 2>&1
has "the second machine starts clean" "$(as_server "$FS" verify 2>&1)" "in step with the remote"
printf 'newer' | S set NEWER --scope all >/dev/null 2>&1
out="$(as_server "$FS" verify 2>&1)"; r=$?
eq "a store behind the remote: verify fails" "$r" "1"
has "a store behind the remote: it is named" "$out" "behind the remote"
as_server "$FS" load >/dev/null 2>&1
yes "and passes again after a load" as_server "$FS" verify
git -C "$T/server/.fastsecrets/store" remote set-url --push origin "$T/no-such-remote.git"
has "a read-only machine is described, not failed" "$(as_server "$FS" verify 2>&1)" "read-only"

# Time limits.
printf 't' | S set OLD --scope mac --ttl 1s >/dev/null 2>&1; sleep 2
has "an expired secret still in the store is a warning" "$(V --offline)" "past their time limit"

# ---- the dirty check covers format and recovery.pub ----
git -C "$FASTSECRETS_DIR" rm -q --cached format
out="$(V --offline)"; r=$?
eq "an uncommitted format: verify fails" "$r" "1"
has "an uncommitted format is named" "$out" "problem: uncommitted changes to the store, recipients, format or recovery.pub: "
has "by its name" "$out" "?? format"
git -C "$FASTSECRETS_DIR" reset -q -- format

# ---- the recovery key on every list ----
# A scope for the server alone, made now: once a recovery key is recorded, the binary
# writes no store file to a list without it. Put in the store further down.
mkdir -p "$T/srv"; printf '# server\n%s\n' "$SERVER" >"$T/srv/srv.txt"
printf 'S=1\n' | "$_FASTSECRETS_BIN" _encrypt "$T/srv/srv.txt" "$T/srv/srv.env.age"
# With no recovery key recorded each list is still read (for its chip keys): a list with
# no store file that does not read is a problem, as it is once a key is recorded.
printf 'hello\n' >"$FASTSECRETS_DIR/recipients/junk.txt"
git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a list that does not read"
out="$(V --offline)"; r=$?
eq "no recovery key, a list that does not read: verify fails" "$r" "1"
has "it is named" "$out" "problem: recipients/junk.txt does not read: "
has "and the store-level warning stays" "$out" "warning: the store has no recovery key"
git -C "$FASTSECRETS_DIR" rm -q recipients/junk.txt && git -C "$FASTSECRETS_DIR" commit -qm "no junk list"
# A chip key on a list (here one with no store file yet), and no recovery key recorded:
# a problem, in place of the store-level warning. The recipient is the test vectors'.
CHIP="$(sed -n 's/^recipient=//p' "$TESTS/../fixtures/chip-vectors/go-age-1.4.0.txt")"
case "$CHIP" in age1tagpq1*) pass ;; *) fail "setup: no chip recipient in the test vectors" ;; esac
printf '# me\n%s\n# a Mac\n%s\n' "$ME" "$CHIP" >"$FASTSECRETS_DIR/recipients/chip.txt"
git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a list with a chip key"
out="$(V --offline)"; r=$?
eq "a chip key with no recovery key: verify fails" "$r" "1"
has "it is named" "$out" "problem: a chip key has no recovery key: if this Mac is lost, so is every scope it alone reads (fastsecrets recovery init)"
hasnt "in place of the store-level warning" "$out" "the store has no recovery key"
eq "and nothing else is a problem" "$(printf '%s\n' "$out" | grep -c '^problem:')" "1"
# A recovery key recorded in recovery.pub, committed and pushed; `edit --reencrypt` then
# puts it on each list it rebuilds (rekey's way; rekey itself needs an installed prefix).
RK="$(mk_key "$T/rk.key")"
printf '# recovery\n%s\n' "$RK" >"$FASTSECRETS_DIR/recovery.pub"
out="$(V --offline)"; r=$?
eq "an uncommitted recovery.pub: verify fails" "$r" "1"
has "an uncommitted recovery.pub is named" "$out" "?? recovery.pub"
git -C "$FASTSECRETS_DIR" add recovery.pub && git -C "$FASTSECRETS_DIR" commit -qm "a recovery key" && git -C "$FASTSECRETS_DIR" push -q 2>/dev/null
out="$(V --offline)"; r=$?
eq "lists without the recorded key: verify fails" "$r" "1"
has "each list without it is named (all)" "$out" "problem: recipients/all.txt lacks the recovery key recovery.pub records: run 'fastsecrets rekey' on a machine that reads scope all"
has "each list without it is named (mac)" "$out" "problem: recipients/mac.txt lacks the recovery key recovery.pub records"
hasnt "a recorded key: no store-level warning" "$out" "the store has no recovery key"
has "the chip key's list without it is named too" "$out" "problem: recipients/chip.txt lacks the recovery key"
hasnt "a recorded key: the chip key is no problem" "$out" "a chip key has no recovery key"
# The chip key's list has no store file: the key goes on by hand, as rekey would add it.
printf '# recovery\n%s\n' "$RK" >>"$FASTSECRETS_DIR/recipients/chip.txt"
git -C "$FASTSECRETS_DIR" commit -qam "the recovery key on the chip key's list" && git -C "$FASTSECRETS_DIR" push -q 2>/dev/null
yes "edit --reencrypt puts it on all's list" S edit --reencrypt all
yes "and on mac's" S edit --reencrypt mac
yes "and mac's logins file moves too" S edit --reencrypt --logins mac
out="$(V --offline)"; r=$?
eq "every list holds it: verify passes ($(printf '%s\n' "$out" | grep '^problem' | head -3 | tr '\n' ';'))" "$r" "0"
hasnt "and nothing says a list lacks it" "$out" "lacks the recovery key"
hasnt "a chip key with a recovery key: no problem" "$out" "a chip key"
if is_mac; then
  answers "[Excluded]    $FASTSECRETS_KEY" "FileVault is On."
  hasnt "the key file outside Time Machine, with a recovery key: no warning" "$(VA)" "Time Machine"
fi
# A list with no store file, committed without the key.
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/new.txt"
git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a new list"
expect_problem "a list with no store file, without the recorded key" "problem: recipients/new.txt lacks the recovery key"
git -C "$FASTSECRETS_DIR" reset -q --hard HEAD~1
# A scope this machine cannot read, its list without the key (one key, one entry: only
# the recovery rule speaks).
cp "$T/srv/srv.txt" "$FASTSECRETS_DIR/recipients/"; cp "$T/srv/srv.env.age" "$FASTSECRETS_DIR/store/"
git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a scope for the server alone"
out="$(V --offline)"; r=$?
eq "a scope this machine cannot read, its list without the key: verify fails" "$r" "1"
has "and that list is named" "$out" "problem: recipients/srv.txt lacks the recovery key recovery.pub records: run 'fastsecrets rekey' on a machine that reads scope srv"
eq "and nothing else is a problem" "$(printf '%s\n' "$out" | grep -c '^problem:')" "1"
git -C "$FASTSECRETS_DIR" reset -q --hard HEAD~1
# A recovery.pub the binary refuses: one problem, not one per scope.
printf 'not a recipient\n' >"$FASTSECRETS_DIR/recovery.pub"
git -C "$FASTSECRETS_DIR" commit -qam "a damaged recovery.pub"
out="$(V --offline)"; r=$?
eq "a refused recovery.pub: verify fails" "$r" "1"
has "it is named" "$out" "problem: recovery.pub does not read: $FASTSECRETS_DIR/recovery.pub"
eq "one problem, not one per scope" "$(printf '%s\n' "$out" | grep -c '^problem:')" "1"
hasnt "and no store-level warning" "$out" "the store has no recovery key"
git -C "$FASTSECRETS_DIR" reset -q --hard HEAD~1
yes "with recovery.pub back, verify passes again" S verify --offline

# ---- a list whose name is not a scope name ----
# Named, each byte outside printable ASCII shown as ? (a control byte, U+009B, U+202E),
# never sent to the terminal. Each list holds this machine's key and the recovery key, so
# only the name speaks. The shown names are written out: this script runs in a UTF-8
# locale, where a bash range would match by character.
for i in 1 2 3 4 5; do
  case "$i" in
    1) n="$(printf 'e\033[31m')"; shown='e?[31m' ;;
    2) n=Prod; shown=Prod ;;
    3) n=-h; shown=-h ;;
    4) n="$(printf 'x\302\23331m')"; shown='x??31m' ;;
    5) n="$(printf 'a\342\200\256b')"; shown='a???b' ;;
  esac
  printf '# me\n%s\n# recovery\n%s\n' "$ME" "$RK" >"$FASTSECRETS_DIR/recipients/$n.txt"
  git -C "$FASTSECRETS_DIR" add -A && git -C "$FASTSECRETS_DIR" commit -qm "a list named against the rule"
  out="$(V --offline)"; r=$?
  eq "list $shown.txt: verify fails" "$r" "1"
  has "list $shown.txt: it is named" "$out" "problem: recipients/$shown.txt: not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name)"
  eq "list $shown.txt: nothing else is a problem" "$(printf '%s\n' "$out" | grep -c '^problem:')" "1"
  case "$out" in *$'\033'*) fail "list $shown.txt: an escape byte reached the output" ;; *) pass ;; esac
  case "$n" in Prod|-h) ;; *) case "$out" in *"$n"*) fail "list $shown.txt: the name as it is reached the output" ;; *) pass ;; esac ;; esac
  git -C "$FASTSECRETS_DIR" reset -q --hard HEAD~1
done
yes "with those lists gone, verify passes again" S verify --offline

# verify changes nothing.
state() { git -C "$FASTSECRETS_DIR" status --porcelain; git -C "$FASTSECRETS_DIR" rev-parse HEAD; shasum "$FASTSECRETS_DIR"/store/*; }
before="$(state)"
V >/dev/null
eq "verify changes nothing" "$(state)" "$before"
finish
