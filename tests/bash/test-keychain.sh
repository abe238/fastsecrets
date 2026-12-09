#!/bin/bash
# The macOS keychain cache, against a throwaway keychain file: the real `security`
# code paths, none of the real secrets.
. "$(dirname "$0")/lib.sh"
is_mac || skip "the keychain is macOS only"
system_tests || skip "touches the real keychain search list; opt in with FASTSECRETS_TEST_SYSTEM=1"
mk_store

# ---- the guard: a store that is not the real one must never reach the login keychain ----
# A separate one-secret store with a name no real secret has, and a private state dir
# (so nothing real could be pruned), in case the guard itself is what is broken.
# Items carry the service name fastsecrets:NAME (plan D8).
item="FASTSECRETS_GUARD_TEST_$$"
_cleanup_hooks="security delete-generic-password -a \"\$USER\" -s fastsecrets:$item >/dev/null 2>&1"
mkdir -p "$T/g/store" "$T/g/recipients"
printf '1\n' >"$T/g/format"  # plan D9
printf '# me\n%s\n' "$ME" >"$T/g/recipients/all.txt"
printf '%s=guard-value\n' "$item" | "$_FASTSECRETS_BIN" _encrypt "$T/g/recipients/all.txt" "$T/g/store/all.env.age"
out="$(FASTSECRETS_DIR="$T/g" FASTSECRETS_STATE_DIR="$T/g-state" FASTSECRETS_BACKEND=keychain "$FS" load --no-pull 2>&1)"; r=$?
eq "loading a sandbox store into the login keychain is refused" "$r" "1"
has "and it says why" "$out" "refusing to load"
no "nothing reached the login keychain" security find-generic-password -a "$USER" -s "fastsecrets:$item"

mk_keychain
kc_has() { security find-generic-password -a "$USER" -s "fastsecrets:$1" "$FASTSECRETS_KEYCHAIN"; }

out="$(S load --no-pull 2>&1)"
has "load fills the keychain" "$out" "loaded 3 secrets"
has "all three were written" "$out" "3 written, 0 unchanged"
eq "get reads the keychain" "$(S get ALPHA)" "alpha-value-1"
eq "get keeps spaces" "$(S get BETA)" "beta value with spaces"
yes "the item really is in the keychain" kc_has ALPHA
out="$(S load --no-pull 2>&1)"
has "a second load rewrites nothing" "$out" "0 written, 3 unchanged"

# A changed value replaces the item; a removed secret is pruned.
printf 'alpha-2' | S set ALPHA --scope all >/dev/null 2>&1
eq "an edit refreshes this machine's keychain at once" "$(S get ALPHA)" "alpha-2"
printf 'keep' | S set KEEP --scope mac >/dev/null 2>&1   # a scope may not be emptied
# Another tool's item under the bare name (the `secrets` CLI's naming), in the same keychain.
security add-generic-password -A -a "$USER" -s GAMMA -w "another-tools-item" "$FASTSECRETS_KEYCHAIN"
yes "rm" S rm GAMMA --yes
no "a removed secret is pruned from the keychain" kc_has GAMMA
yes "the prune touched only fastsecrets: items" security find-generic-password -a "$USER" -s GAMMA "$FASTSECRETS_KEYCHAIN"
rc "and get no longer finds it" 1 S get GAMMA

# Values that break naive quoting, through `security -i` and back.
for v in 'a"b' "a'b" 'a\b\\c' 'a$b${c}$(d)`e`' 'a=b==' ' lead and trail ' 'pässwörd-日本' 'x&y<z>' '-dash' '%s%n' 'deadbeef00112233' 'a;b|c#d'; do
  printf '%s' "$v" | S set NASTY --scope mac >/dev/null 2>&1
  eq "an awkward value survives the keychain" "$(S get NASTY)" "$v"
done
long="$(head -c 6000 /dev/urandom | base64 | tr -d '\n' | head -c 6000)"
printf '%s' "$long" | S set LONG --scope mac >/dev/null 2>&1
eq "a 6000 character value survives the keychain" "$(S get LONG)" "$long"

# The value must not be on a command line while it is written. A wrapper records every
# argument `security` is called with, then runs the real one.
mkdir "$T/rec"
cat >"$T/rec/security" <<'SH'
#!/bin/bash
printf '%s\n' "$*" >>"$SECURITY_ARGV_LOG"
exec /usr/bin/security "$@"
SH
chmod +x "$T/rec/security"
export SECURITY_ARGV_LOG="$T/argv.log"
printf 'argv-canary-value-77' | PATH="$T/rec:$PATH" "$FS" set CANARY --scope mac >/dev/null 2>&1
eq "it was stored" "$(S get CANARY)" "argv-canary-value-77"
yes "the wrapper saw the keychain calls" grep -q 'find-generic-password' "$T/argv.log"
no "a value is never an argument to security" grep -qF 'argv-canary-value-77' "$T/argv.log"
printf 'argv-canary-nön-ascii "q" \\b' | PATH="$T/rec:$PATH" "$FS" set CANARY2 --scope mac >/dev/null 2>&1
no "nor a non-ASCII value with quotes and backslashes" grep -qF 'argv-canary-n' "$T/argv.log"
eq "which still round-trips" "$(S get CANARY2)" 'argv-canary-nön-ascii "q" \b'
yes "the wrapper would have seen a value passed as an argument" grep -q 'add-generic-password' <(PATH="$T/rec:$PATH" security add-generic-password -A -a "$USER" -s WRAPCHECK -w wrap-check-value "$FASTSECRETS_KEYCHAIN" 2>&1; cat "$T/argv.log")
# Too long for one `security -i` line: kept out of the keychain, served from the store.
big="argv-canary-long-$(head -c 4000 /dev/urandom | base64 | tr -d '\n' | head -c 4000)"
printf '%s' "$big" | PATH="$T/rec:$PATH" "$FS" set BIG --scope mac >/dev/null 2>&1
no "a long value is never an argument either" grep -qF 'argv-canary-long' "$T/argv.log"
no "it is kept out of the keychain" kc_has BIG
eq "and is served from the store" "$(S get BIG)" "$big"
has "load says so" "$(S load --no-pull 2>&1)" "too long for the keychain"
yes "verify does not call it missing" S verify --offline

# ---- an edit that could not refresh the keychain ----
# The stale marker stands in for "the refresh failed" (over ssh the keychain is locked).
printf 'fresh-in-store' | S set STALEME --scope mac >/dev/null 2>&1
security delete-generic-password -a "$USER" -s fastsecrets:STALEME "$FASTSECRETS_KEYCHAIN" >/dev/null 2>&1
security add-generic-password -A -a "$USER" -s fastsecrets:STALEME -w "old-in-keychain" "$FASTSECRETS_KEYCHAIN"
eq "normally the keychain answers" "$(S get STALEME)" "old-in-keychain"
: >"$T/state/stale"
eq "with the stale marker the store answers" "$(S get STALEME)" "fresh-in-store"
has "verify mentions it" "$(S verify --offline 2>&1)" "could not refresh"
S load --no-pull >/dev/null 2>&1
no "a successful load clears the marker" test -e "$T/state/stale"
eq "and the keychain is right again" "$(S get STALEME)" "fresh-in-store"
# A locked keychain during an edit leaves the marker, so a removed secret is not served.
printf 'to-remove' | S set GONE --scope mac >/dev/null 2>&1
PATH="$T/shimlock:$PATH"; mkdir -p "$T/shimlock"; printf '#!/bin/bash\nexit 36\n' >"$T/shimlock/security"; chmod +x "$T/shimlock/security"
S rm GONE --yes >/dev/null 2>&1
PATH="${PATH#"$T/shimlock:"}"
yes "an edit whose refresh failed leaves the marker" test -e "$T/state/stale"
yes "the keychain still holds the removed secret" kc_has GONE
no "but get no longer serves it" S get GONE
S load --no-pull >/dev/null 2>&1

# ---- time limits in the keychain ----
printf 'kc-temp' | S set KTEMP --scope mac --ttl 8s >/dev/null 2>&1
eq "served from the keychain inside the limit" "$(S get KTEMP)" "kc-temp"
yes "it is in the keychain" kc_has KTEMP
sleep 9
no "refused after the limit, with no load in between" S get KTEMP
no "and the keychain copy was deleted" kc_has KTEMP
has "a later load reports it expired" "$(S load --no-pull 2>&1)" "1 expired"

# ---- a keychain that cannot be read: fall back to the store ----
# A shim stands in for a locked keychain (exit 36 is what every ssh session gets).
mkdir "$T/shim"
cat >"$T/shim/security" <<'SH'
#!/bin/bash
exit 36
SH
chmod +x "$T/shim/security"
eq "a locked keychain falls back to decrypting the store" "$(PATH="$T/shim:$PATH" "$FS" get ALPHA)" "alpha-2"
out="$(PATH="$T/shim:$PATH" "$FS" load --no-pull 2>&1)"; r=$?
eq "load says the keychain is locked instead of half-writing" "$r" "1"
has "and how to proceed" "$out" "locked in this session"
eq "nothing was changed by that load" "$(S get ALPHA)" "alpha-2"
has "verify notes it could not check the keychain" "$(PATH="$T/shim:$PATH" "$FS" verify --offline 2>&1)" "keychain is locked"

# ---- verify compares the keychain with the store ----
has "verify sees the keychain matches" "$(S verify --offline 2>&1)" "match the store"
security delete-generic-password -a "$USER" -s fastsecrets:ALPHA "$FASTSECRETS_KEYCHAIN" >/dev/null 2>&1
security add-generic-password -A -a "$USER" -s fastsecrets:ALPHA -w "an-old-value" "$FASTSECRETS_KEYCHAIN"
out="$(S verify --offline 2>&1)"; r=$?
eq "verify fails on a stale keychain value" "$r" "1"
has "and names the problem" "$out" "hold a different value"
S load --no-pull >/dev/null 2>&1
eq "load repairs it" "$(S get ALPHA)" "alpha-2"
finish
