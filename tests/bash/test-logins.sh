#!/bin/bash
# Website logins.
. "$(dirname "$0")/lib.sh"
mk_store

no "list with no logins exits 1" S login list
yes "set a login" bash -c "printf 'hunter2-pw' | '$FS' login set github.com --user alice --url https://github.com/login --note 'personal'"
eq "the password is the default field" "$(S login get github.com)" "hunter2-pw"
eq "username" "$(S login get github.com --field username)" "alice"
eq "url" "$(S login get github.com --field url)" "https://github.com/login"
eq "note" "$(S login get github.com --field note)" "personal"
eq "no trailing newline" "$(S login get github.com | wc -c | tr -d ' ')" "10"
yes "logins go to the mac scope by default" test -f "$FASTSECRETS_DIR/store/mac.logins.age"
no "and not to the scope the server reads" test -f "$FASTSECRETS_DIR/store/all.logins.age"
rc "the server's key cannot open them: not for this key" 3 opens "$T/server.key" "$FASTSECRETS_DIR/store/mac.logins.age"

# The usage text in a direct run of the helper, with no binary named (no hand-off) and only
# recipients/all.txt: the default it cannot work out is none, and --help and a usage error
# still exit 0 and 2.
mkdir -p "$T/nobin/recipients"; cp "$FASTSECRETS_DIR/recipients/all.txt" "$T/nobin/recipients/"; printf '1\n' >"$T/nobin/format"
out="$(env -u _FASTSECRETS_BIN FASTSECRETS_DIR="$T/nobin" "$BIN/fastsecrets-login" --help 2>&1)"; r=$?
eq "login --help with no binary named: exit 0" "$r" "0"
has "and the usage text" "$out" "usage: fastsecrets login set NAME"
rc "a usage error with no binary named: exit 2" 2 env -u _FASTSECRETS_BIN FASTSECRETS_DIR="$T/nobin" "$BIN/fastsecrets-login" nosuch

out="$(S login list)"
has "list shows the name" "$out" "github.com"
has "list shows the username" "$out" "alice"
hasnt "list never shows a password" "$out" "hunter2-pw"
hasnt "list never shows a note" "$out" "personal"

# Changing only the password keeps the other fields.
printf 'new-pw-2' | S login set github.com >/dev/null 2>&1
eq "the password changed" "$(S login get github.com)" "new-pw-2"
eq "the username was kept" "$(S login get github.com --field username)" "alice"
eq "the url was kept" "$(S login get github.com --field url)" "https://github.com/login"
eq "still one entry" "$(plain mac logins | grep -c '^github.com')" "1"
printf 'new-pw-2' | S login set github.com --user alice2 --note '' >/dev/null 2>&1
eq "a passed field changes" "$(S login get github.com --field username)" "alice2"
no "a cleared field reads as absent" S login get github.com --field note

# Awkward passwords.
for v in 'p"q' "p'q" 'p\q' 'p$q `r` $(s)' 'p,q;r' ' spaces around ' 'pässwörd-日本' '=starts-with-equals' 'a%sb'; do
  printf '%s' "$v" | S login set nasty.example >/dev/null 2>&1
  eq "an awkward password survives" "$(S login get nasty.example)" "$v"
done
no "a password with a tab is refused" bash -c "printf 'a\tb' | '$FS' login set tab.example"
no "an empty password is refused" bash -c "printf '' | '$FS' login set empty.example"
rc "a bad name is a usage error" 2 bash -c "printf 'x' | '$FS' login set 'bad name'"
rc "a name starting with a dash is a usage error" 2 bash -c "printf 'x' | '$FS' login set -- -bad"
rc "an unknown field is a usage error" 2 S login get github.com --field nope
# Names are compared as text: awk would otherwise call 10.1 and 10.10 the same number.
printf 'pw-ten-ten' | S login set 10.10 >/dev/null 2>&1
no "a name is not matched numerically" S login get 10.1
eq "the exact name still works" "$(S login get 10.10)" "pw-ten-ten"
S login rm 10.10 --yes >/dev/null 2>&1
no "a missing login fails" S login get nosuch.example
eq "a failed get prints nothing" "$(S login get nosuch.example 2>/dev/null)" ""

# The same name in two scopes is ambiguous, so it is refused up front.
no "the same name in another scope is refused" bash -c "printf 'x' | '$FS' login set github.com --scope all"
yes "a different name can go to another scope" bash -c "printf 'srv-pw' | '$FS' login set server.example --scope all --user root"
eq "it reads back" "$(S login get server.example)" "srv-pw"
mk_server
as_server "$FS" load >/dev/null 2>&1
eq "the server reads a login in its scope" "$(as_server "$FS" login get server.example)" "srv-pw"
no "the server cannot read a Mac-only login" as_server "$FS" login get github.com
has "load checks the logins" "$(S load --no-pull 2>&1)" "logins ok"

# rm, down to an empty file.
yes "rm" S login rm nasty.example --yes
no "it is gone" S login get nasty.example
no "rm of a missing login fails" S login rm nosuch.example --yes
yes "rm the last login in a scope" S login rm server.example --yes
yes "the scope's logins file is still valid" S load --no-pull

# A recipients change re-encrypts the logins file as well as the secrets.
printf '# third\n%s\n' "$(mk_key "$T/third.key")" >>"$FASTSECRETS_DIR/recipients/mac.txt"
yes "re-encrypt the scope" S edit --reencrypt mac
yes "the new key reads the secrets" opens "$T/third.key" "$FASTSECRETS_DIR/store/mac.env.age"
yes "and the logins, without being asked" opens "$T/third.key" "$FASTSECRETS_DIR/store/mac.logins.age"
yes "all committed and pushed" test "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" = "$(git -C "$T/origin.git" rev-parse main)"
yes "nothing left uncommitted" test -z "$(git -C "$FASTSECRETS_DIR" status --porcelain)"

# No 'mac' scope: 'all' is the default only while it reaches this machine alone (a recovery
# key aside). An 'all' that also reaches the server needs --scope, said out loud.
git -C "$FASTSECRETS_DIR" rm -q recipients/mac.txt store/mac.env.age store/mac.logins.age
git -C "$FASTSECRETS_DIR" commit -qm "no mac scope"
git -C "$FASTSECRETS_DIR" push -q origin main 2>/dev/null
out="$(printf 'x' | S login set noscope.example 2>&1)"; code=$?
eq "no mac scope and a shared 'all': refused" "$code" "1"
has "it asks for --scope" "$out" "--scope"
no "nothing was stored" S login get noscope.example
yes "--scope all is accepted" bash -c "printf 'all-pw' | '$FS' login set noscope.example --scope all"
eq "it reads back" "$(S login get noscope.example)" "all-pw"
# The recovery key is the one recovery.pub records, whatever comment sits above it.
REC="$(mk_key "$T/recovery.key")"
printf '%s\n' "$REC" >"$FASTSECRETS_DIR/recovery.pub"
git -C "$FASTSECRETS_DIR" add recovery.pub && git -C "$FASTSECRETS_DIR" commit -qm "record a recovery key" && git -C "$FASTSECRETS_DIR" push -q origin main 2>/dev/null
printf '# me\n%s\n# offline\n%s\n' "$ME" "$REC" >"$FASTSECRETS_DIR/recipients/all.txt"
yes "re-encrypt 'all' to this machine and a recovery key" S edit --reencrypt all
yes "an 'all' that reaches only this machine is the default" bash -c "printf 'solo-pw' | '$FS' login set solo.example"
eq "it went to 'all'" "$(S login get solo.example)" "solo-pw"
has "and is in the all scope" "$(plain all logins)" "solo.example"
# A machine's key under a '# recovery' comment, which recovery.pub does not record, is a
# machine: 'all' then reaches two of them and is not the default.
has "with the recorded recovery key, 'all' is the default" "$(S login --help 2>&1)" "(here: all)"
cp "$FASTSECRETS_DIR/recipients/all.txt" "$T/all.keep"
printf '# me\n%s\n# recovery\n%s\n' "$ME" "$SERVER" >"$FASTSECRETS_DIR/recipients/all.txt"
has "a machine under a '# recovery' comment counts as a machine" "$(S login --help 2>&1)" "(here: none, pass --scope)"
cp "$T/all.keep" "$FASTSECRETS_DIR/recipients/all.txt"

hasnt "passwords are never logged" "$(cat "$T/state/access.log")" "new-pw-2"
has "login reads are logged" "$(cat "$T/state/access.log")" "login-get"
finish
