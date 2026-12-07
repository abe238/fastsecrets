#!/bin/bash
# The recovery key: made, locked with a passphrase, enrolled in every scope, and able
# to open the store with nothing else.
. "$(dirname "$0")/lib.sh"
mk_store
printf 'pw' | S login set site.example --user u >/dev/null 2>&1
PASSPHRASE="correct horse battery staple"

rc "no subcommand is a usage error" 2 S recovery
no "it needs a terminal" S recovery init --out "$T/r.age"
no "nothing was written without one" test -e "$T/r.age"
out="$(FASTSECRETS_AGENT=1 pty -- "$FS" recovery init --out "$T/r.age" 2>&1)"
has "an agent shell is refused" "$out" "refused in an AI agent"

# A passphrase that is confirmed wrongly the third time enrolls nothing.
out="$(pty "$PASSPHRASE" "$PASSPHRASE" "not the passphrase" -- "$FS" recovery init --out "$T/bad.age" 2>&1)"; r=$?
eq "a passphrase you cannot repeat enrolls nothing" "$r" "1"
no "and leaves no file" test -e "$T/bad.age"
hasnt "and no recipient" "$(cat "$FASTSECRETS_DIR/recipients/all.txt")" "recovery"

out="$(pty "$PASSPHRASE" "$PASSPHRASE" "$PASSPHRASE" -- "$FS" recovery init --out "$T/r.age" 2>&1)"; r=$?
eq "init succeeds" "$r" "0"
has "it reports the scopes" "$out" "enrolled in: all mac"
yes "the locked key exists" test -s "$T/r.age"
eq "it is private" "$(ls -l "$T/r.age" | cut -c1-10)" "-rw-------"
no "the file is not a bare key" grep -q 'AGE-SECRET-KEY' "$T/r.age"
has "all.txt lists the recovery key" "$(cat "$FASTSECRETS_DIR/recipients/all.txt")" "# recovery"
has "mac.txt lists the recovery key" "$(cat "$FASTSECRETS_DIR/recipients/mac.txt")" "# recovery"
yes "committed and pushed" test "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" = "$(git -C "$T/origin.git" rev-parse main)"
yes "nothing left uncommitted" test -z "$(git -C "$FASTSECRETS_DIR" status --porcelain)"
eq "this machine still reads everything" "$(S get GAMMA)" "gamma-value-3"
no "a second init is refused" pty "$PASSPHRASE" "$PASSPHRASE" "$PASSPHRASE" -- "$FS" recovery init --out "$T/r2.age"

# The drill, the way a person with nothing but the file and the passphrase does it.
pty "$PASSPHRASE" -- sh -c "age -d '$T/r.age' >'$T/unlocked.key'" >/dev/null 2>&1
eq "the recovery key opens a secrets file" "$(age -d -i "$T/unlocked.key" "$FASTSECRETS_DIR/store/mac.env.age" | grep '^GAMMA=')" "GAMMA=gamma-value-3"
has "and the logins file" "$(age -d -i "$T/unlocked.key" "$FASTSECRETS_DIR/store/mac.logins.age")" "site.example"
eq "and the other scope" "$(age -d -i "$T/unlocked.key" "$FASTSECRETS_DIR/store/all.env.age" | grep -c '^ALPHA=')" "1"
rm -f "$T/unlocked.key"

out="$(pty "$PASSPHRASE" -- "$FS" recovery test "$T/r.age" 2>&1)"; r=$?
eq "recovery test passes" "$r" "0"
has "it covers every store file" "$out" "all 3 store file(s) open"
out="$(pty "wrong" -- "$FS" recovery test "$T/r.age" 2>&1)"; r=$?
eq "a wrong passphrase fails the test" "$r" "1"

# A scope the recovery key was never added to must fail the test, loudly.
printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/solo.txt"
printf 'SOLO=1\n' | age -R "$FASTSECRETS_DIR/recipients/solo.txt" -o "$FASTSECRETS_DIR/store/solo.env.age"
out="$(pty "$PASSPHRASE" -- "$FS" recovery test "$T/r.age" 2>&1)"; r=$?
eq "a scope the recovery key cannot open fails the test" "$r" "1"
has "and names it" "$out" "solo.env.age: DOES NOT open"
finish
