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

# verify changes nothing.
state() { git -C "$FASTSECRETS_DIR" status --porcelain; git -C "$FASTSECRETS_DIR" rev-parse HEAD; shasum "$FASTSECRETS_DIR"/store/*; }
before="$(state)"
V >/dev/null
eq "verify changes nothing" "$(state)" "$before"
finish
