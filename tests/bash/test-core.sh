#!/bin/bash
# The commands that existed before 2.0: get, set, rm, list, edit, load. Plus the two
# machine story: an edit on one machine reaches another through the remote.
. "$(dirname "$0")/lib.sh"
mk_store

# ---- get ----
eq "get returns the value" "$(S get ALPHA)" "alpha-value-1"
eq "get keeps spaces" "$(S get BETA)" "beta value with spaces"
eq "get reads the mac scope" "$(S get GAMMA)" "gamma-value-3"
eq "get prints no trailing newline" "$(S get ALPHA | wc -c | tr -d ' ')" "13"
rc "get of a missing secret exits 1" 1 S get NOPE
rc "get with no name is a usage error" 2 S get
rc "get with two names is a usage error" 2 S get ALPHA BETA
eq "a failed get prints nothing on stdout" "$(S get NOPE 2>/dev/null)" ""
has "a missing secret says so" "$(S get NOPE 2>&1)" "not found"

# ---- list ----
out="$(S list)"
has "list shows names" "$out" "ALPHA"
has "list shows scopes" "$out" "mac"
hasnt "list never shows a value" "$out" "alpha-value-1"
eq "list --scope filters" "$(S list --scope mac | grep -c GAMMA)" "1"
eq "list --scope leaves the others out" "$(S list --scope mac | grep -c ALPHA)" "0"
rc "list of an unknown scope exits 1" 1 S list --scope nosuch

# ---- set ----
yes "set a new secret from stdin" bash -c "printf 'delta-4' | '$FS' set DELTA --scope mac"
eq "the new secret reads back" "$(S get DELTA)" "delta-4"
yes "set strips one trailing newline" bash -c "printf 'eps-5\n' | '$FS' set EPS --scope mac"
eq "no newline was stored" "$(S get EPS)" "eps-5"
yes "replace a value" bash -c "printf 'alpha-NEW' | '$FS' set ALPHA --scope all"
eq "the replaced value reads back" "$(S get ALPHA)" "alpha-NEW"
eq "replacing keeps the position" "$(plain all | grep -n '^ALPHA=' | cut -d: -f1)" "1"
eq "replacing did not duplicate" "$(plain all | grep -c '^ALPHA=')" "1"
no "an empty value is refused" bash -c "printf '' | '$FS' set EMPTY --scope mac"
no "a multi-line value is refused" bash -c "printf 'a\nb' | '$FS' set MULTI --scope mac"
rc "a bad name is a usage error" 2 bash -c "printf 'x' | '$FS' set 'bad-name' --scope mac"
rc "a name starting with a digit is a usage error" 2 bash -c "printf 'x' | '$FS' set 1BAD --scope mac"
# In a UTF-8 locale bash 3.2 let these through: [A-Za-z] matched by collation.
rc "an accented name is a usage error, in a UTF-8 locale too" 2 bash -c "printf 'x' | LC_ALL=en_US.UTF-8 '$FS' set 'Straße' --scope mac"
rc "and without LC_ALL set" 2 bash -c "printf 'x' | '$FS' set 'ñame' --scope mac"
no "an unknown scope is refused" bash -c "printf 'x' | '$FS' set X --scope nosuch"
# Values that break naive quoting.
for v in 'a"b' "a'b" 'a\b\\c' 'a$b${c}$(d)`e`' 'a=b==' '  lead and trail  ' 'pässwörd-日本' 'x&y<z>' '-dash' '%s%n'; do
  printf '%s' "$v" | S set NASTY --scope mac >/dev/null 2>&1
  eq "an awkward value survives a round trip" "$(S get NASTY)" "$v"
done
long="$(head -c 6000 /dev/urandom | base64 | tr -d '\n' | head -c 6000)"
printf '%s' "$long" | S set LONG --scope mac >/dev/null 2>&1
eq "a 6000 character value survives" "$(S get LONG)" "$long"

# ---- duplicate across scopes ----
plain mac >"$T/m"; printf 'ALPHA=shadow\n' >>"$T/m"
"$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/store/mac.env.age" <"$T/m"
no "a name in two scopes is refused by get" S get ALPHA
has "and get says why" "$(S get ALPHA 2>&1)" "more than one readable scope"
no "and refused by load" S load --no-pull
git -C "$FASTSECRETS_DIR" checkout -q store/mac.env.age

# ---- rm ----
yes "rm finds the scope" S rm DELTA --yes
no "the removed secret is gone" S get DELTA
no "rm of a missing secret fails" S rm NOPE --yes
for alias in delete remove; do
  has "$alias is rm" "$(S $alias NOPE --yes 2>&1)" "no secret named 'NOPE'"
done

# ---- edit ----
cat >"$T/ed-add" <<'ED'
#!/bin/bash
echo "EDITED=by-editor" >>"$1"
ED
cat >"$T/ed-noop" <<'ED'
#!/bin/bash
exit 0
ED
cat >"$T/ed-bad" <<'ED'
#!/bin/bash
echo "this is not key value" >>"$1"
ED
cat >"$T/ed-empty" <<'ED'
#!/bin/bash
echo "EMPTYVAL=" >>"$1"
ED
cat >"$T/ed-wipe" <<'ED'
#!/bin/bash
echo "# nothing left" >"$1"
ED
cat >"$T/ed-badexp" <<'ED'
#!/bin/bash
echo "#@expires ALPHA tomorrow" >>"$1"
ED
chmod +x "$T"/ed-*
# An editor shows every value. With no terminal vi prints the scope and then fails, so
# an interactive edit is refused there, and in an agent's shell.
out="$(EDITOR="$T/ed-add" "$FS" edit all 2>&1 </dev/null)"; r=$?
eq "an editor with no terminal is refused" "$r" "1"
has "and says what to use instead" "$out" "fastsecrets set NAME"
out="$(FASTSECRETS_AGENT=1 pty -- env EDITOR="$T/ed-add" "$FS" edit all 2>&1)"; r=$?
eq "an editor in an agent's shell is refused" "$r" "1"
no "and neither changed anything" S get EDITED
yes "edit through an editor" E "$T/ed-add" all
eq "the edit landed" "$(S get EDITED)" "by-editor"
yes "an edit that changes nothing exits 0" E "$T/ed-noop" all
# ssh and launchd start a helper with a PATH that lacks Homebrew's folders, where git may
# live: the helper adds them at the end, after the folders the caller gave (decoys first).
printf '#!/bin/sh\nprintf "%%s" "$PATH" >"%s/ed-path.out"\n' "$T" >"$T/ed-path"; chmod +x "$T/ed-path"
pty -- env PATH="$T/decoys:/usr/bin:/bin" EDITOR="$T/ed-path" "$FS" edit all >/dev/null 2>&1
eq "a helper adds Homebrew's folders at the end of PATH" "$(cat "$T/ed-path.out" 2>/dev/null)" \
  "$T/decoys:/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin"
before="$(shasum "$FASTSECRETS_DIR/store/all.env.age")"
no "a line that is not KEY=value is refused" E "$T/ed-bad" all
# A line that fails is often a value pasted where a name should be. Never quote it.
printf '#!/bin/bash\necho "sk-live-PASTED-BY-MISTAKE-123" >>"$1"\n' >"$T/ed-paste"; chmod +x "$T/ed-paste"
out="$(E "$T/ed-paste" all 2>&1)"
hasnt "a refused line is never echoed back" "$out" "PASTED-BY-MISTAKE"
has "it is named by its line number instead" "$out" "line 4 is not KEY=value"
printf '#!/bin/bash\necho "c2VjcmV0LXZhbHVlLWhlcmU=" >>"$1"\n' >"$T/ed-b64"; chmod +x "$T/ed-b64"
out="$(E "$T/ed-b64" all 2>&1)"
hasnt "nor is a pasted base64 value, which looks like a name" "$out" "c2VjcmV0"
no "an empty value is refused" E "$T/ed-empty" all
no "an edit that leaves no secrets is refused" E "$T/ed-wipe" all
no "a time limit that does not parse is refused" E "$T/ed-badexp" all
printf '#!/bin/bash\necho "ALPHA=again" >>"$1"\n' >"$T/ed-dup"; chmod +x "$T/ed-dup"
no "a name twice in one scope is refused" E "$T/ed-dup" all
out="$(printf 'x' | S set ALPHA --scope mac 2>&1)"; r=$?
eq "a name that already lives in another scope is refused" "$r" "1"
has "and says where it is" "$out" "already exists in the 'all' scope"
eq "the original is untouched" "$(S get ALPHA)" "alpha-NEW"
eq "a refused edit leaves the ciphertext untouched" "$(shasum "$FASTSECRETS_DIR/store/all.env.age")" "$before"
rc "an unknown option is a usage error" 2 S edit --nope
no "a scope with no recipients file is refused" S edit nosuch
eq "nothing is left beside the store" "$(find "$FASTSECRETS_DIR/store" -type f ! -name '*.age' | wc -l | tr -d ' ')" "0"
no "the lock is released" lock_busy
yes "everything was committed" test -z "$(git -C "$FASTSECRETS_DIR" status --porcelain)"
yes "and pushed" test "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" = "$(git -C "$T/origin.git" rev-parse main)"

# ---- reencrypt after a recipients change ----
printf '# third\n%s\n' "$(mk_key "$T/third.key")" >>"$FASTSECRETS_DIR/recipients/all.txt"
no "a recipients change with no re-encrypt is refused, not ignored" E "$T/ed-noop" all
rc "the new key cannot read yet: not for this key" 3 opens "$T/third.key" "$FASTSECRETS_DIR/store/all.env.age"
yes "re-encrypt" S edit --reencrypt all
yes "the new key can read after the re-encrypt" opens "$T/third.key" "$FASTSECRETS_DIR/store/all.env.age"
eq "the content is unchanged by a re-encrypt" "$(S get ALPHA)" "alpha-NEW"
# Removing this machine from a scope must be refused: it would lock itself out.
grep -v "$ME" "$FASTSECRETS_DIR/recipients/mac.txt" >"$T/r"; printf '# other\n%s\n' "$SERVER" >>"$T/r"; cp "$T/r" "$FASTSECRETS_DIR/recipients/mac.txt"
no "encrypting yourself out of a scope is refused" S edit --reencrypt mac
git -C "$FASTSECRETS_DIR" checkout -q recipients/mac.txt

# ---- load (the store-only path) ----
out="$(S load 2>&1)"
has "load verifies" "$out" "verified"
has "load counts both scopes" "$out" "2 readable scope"
rc "load with an unknown option is a usage error" 2 S load --nope
rc "render needs a path" 2 S load --render
yes "render writes a file" S load --no-pull --render "$T/out/env"
eq "the render file is private" "$(ls -l "$T/out/env" | cut -c1-10)" "-rw-------"
eq "the render file holds every secret" "$(grep -c = "$T/out/env")" "$(S list | tail -n +2 | wc -l | tr -d ' ')"
rc "render refuses a directory" 2 S load --no-pull --render "$T/out"

# ---- a second machine ----
mk_server
out="$(as_server "$FS" load 2>&1)"
has "the server reads its scope" "$out" "scope all: ok"
has "the server is told mac is not for it" "$out" "not encrypted to this machine"
eq "the server gets a value" "$(as_server "$FS" get ALPHA)" "alpha-NEW"
no "the server cannot read a Mac-only secret" as_server "$FS" get GAMMA
printf 'from-main-machine' | S set SYNCED --scope all >/dev/null 2>&1
no "the server does not see a new secret before it syncs" as_server "$FS" get SYNCED
as_server "$FS" load >/dev/null 2>&1
eq "the server sees it after 'fastsecrets load'" "$(as_server "$FS" get SYNCED)" "from-main-machine"
# An edit on the server reaches this machine too.
yes "the server can edit the scope it reads" bash -c "printf 'from-server' | FASTSECRETS_DIR='$T/server/.fastsecrets/store' FASTSECRETS_KEY='$T/server.key' FASTSECRETS_STATE_DIR='$T/server-state' '$FS' set SRV --scope all"
S load >/dev/null 2>&1
eq "this machine sees the server's edit" "$(S get SRV)" "from-server"

# ---- a machine that can pull but not push ----
git -C "$T/server/.fastsecrets/store" remote set-url --push origin "$T/no-such-remote.git"
head_before="$(git -C "$T/server/.fastsecrets/store" rev-parse HEAD)"
out="$(printf 'x' | as_server "$FS" set RO --scope all 2>&1)"; r=$?
eq "an edit on a read-only machine is refused" "$r" "1"
has "and it says why" "$out" "cannot push"
eq "and it committed nothing" "$(git -C "$T/server/.fastsecrets/store" rev-parse HEAD)" "$head_before"
yes "and it left the checkout clean" test -z "$(git -C "$T/server/.fastsecrets/store" status --porcelain)"
yes "so the read-only machine can still sync" as_server "$FS" load

# ---- an edit is all or nothing ----
state() { git -C "$FASTSECRETS_DIR" rev-parse HEAD; git -C "$FASTSECRETS_DIR" status --porcelain; shasum "$FASTSECRETS_DIR"/store/*; }
before="$(state)"
# The commit is refused (a hook says no; a new machine with no git identity does the same).
printf '#!/bin/sh\nexit 1\n' >"$FASTSECRETS_DIR/.git/hooks/commit-msg"; chmod +x "$FASTSECRETS_DIR/.git/hooks/commit-msg"
out="$(printf 'v' | S set NOCOMMIT --scope mac 2>&1)"; r=$?
eq "a refused commit fails the edit" "$r" "1"
has "and says it was undone" "$out" "undone"
eq "and leaves the store exactly as it was" "$(state)" "$before"
no "the value is not served" S get NOCOMMIT
rm -f "$FASTSECRETS_DIR/.git/hooks/commit-msg"
# The push is refused after the preflight passed (the remote moved, or dropped).
printf '#!/bin/sh\nexit 1\n' >"$T/origin.git/hooks/pre-receive"; chmod +x "$T/origin.git/hooks/pre-receive"
out="$(printf 'v' | S set NOPUSH --scope mac 2>&1)"; r=$?
eq "a refused push fails the edit" "$r" "1"
has "and says it was undone" "$out" "undone"
eq "and leaves no local commit and no change" "$(state)" "$before"
no "the value is not served" S get NOPUSH
out="$(printf 'pw' | S login set first.example --user u 2>&1)"; r=$?
eq "a refused push of a brand new file fails too" "$r" "1"
no "and the new file is not left behind" test -e "$FASTSECRETS_DIR/store/mac.logins.age"
eq "still exactly as it was" "$(state)" "$before"
rm -f "$T/origin.git/hooks/pre-receive"
yes "and the next edit works" bash -c "printf 'v' | '$FS' set AFTERUNDO --scope mac"
yes "in step with the remote again" test "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" = "$(git -C "$T/origin.git" rev-parse main)"

# ---- a signal in the middle of an edit ----
printf '#!/bin/bash\nsleep 30\n' >"$T/ed-slow"; chmod +x "$T/ed-slow"
before="$(state)"
E "$T/ed-slow" mac >/dev/null 2>&1 & e=$!
sleep 2
yes "the lock is held while the editor is open" lock_busy
# What Ctrl-C or a harness killing the process group does: the edit and its editor both
# get the signal. (bash runs a trap only once the foreground child has exited, so an
# edit signaled alone cleans up when its editor closes.)
pkill -TERM -f "$BIN/fastsecrets-edit mac" 2>/dev/null; pkill -TERM -f "$T/ed-slow" 2>/dev/null; wait "$e" 2>/dev/null
# The terminal wrapper can return a moment before the edit has finished cleaning up.
for _ in 1 2 3 4 5 6 7 8 9 10; do lock_busy || break; sleep 0.5; done
no "a terminated edit releases the lock" lock_busy
eq "and leaves no scratch directory" "$(find "${TMPDIR:-/tmp}" /dev/shm -maxdepth 1 -name 'fastsecrets-edit.??????' -newer "$T/ed-slow" 2>/dev/null | wc -l | tr -d ' ')" "0"
eq "and changes nothing" "$(state)" "$before"

# ---- a signal while the change is being published ----
# The pre-push hook stalls the push; TERM arrives in the middle. The edit must finish
# publishing (or undo), never stop half way.
# (The hook also runs for the dry-run preflight; it stalls on its second call, the real push.)
printf '#!/bin/sh\nif [ -e "%s/preflight-done" ]; then touch "%s/pushing"; sleep 3; else touch "%s/preflight-done"; fi\n' "$T" "$T" "$T" >"$FASTSECRETS_DIR/.git/hooks/pre-push"
chmod +x "$FASTSECRETS_DIR/.git/hooks/pre-push"
( printf 'v' | S set MIDPUSH --scope mac >/dev/null 2>&1 ) & e=$!
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do [ -e "$T/pushing" ] && break; sleep 0.5; done
yes "the push was under way when the signal was sent" test -e "$T/pushing"
pkill -TERM -f "$BIN/fastsecrets-edit mac" 2>/dev/null; wait "$e" 2>/dev/null
rm -f "$FASTSECRETS_DIR/.git/hooks/pre-push"
eq "a signal during the push does not stop it half way" "$(S get MIDPUSH 2>/dev/null)" "v"
yes "local and remote agree afterwards" test "$(git -C "$FASTSECRETS_DIR" rev-parse HEAD)" = "$(git -C "$T/origin.git" rev-parse main)"
yes "and nothing is left uncommitted" test -z "$(git -C "$FASTSECRETS_DIR" status --porcelain -- store recipients)"

# ---- plaintext scratch left by a run that was killed outright ----
base="${TMPDIR:-/tmp}"; [ "$(uname -s)" = "Linux" ] && [ -d /dev/shm ] && base=/dev/shm
old="$(mktemp -d "$base/fastsecrets-edit.XXXXXX")"; echo "LEFTOVER=plaintext" >"$old/mac"; touch -t 202001010000 "$old"
fresh="$(mktemp -d "$base/fastsecrets-set.XXXXXX")"
printf 'v' | S set SWEEP --scope mac >/dev/null 2>&1
no "an old scratch directory is swept by the next edit" test -e "$old"
yes "a fresh one (a command still running) is left alone" test -d "$fresh"
rmdir "$fresh"

# ---- two edits at once ----
for k in A B; do printf '#!/bin/bash\nsleep 2\necho RACE_%s=1 >>"$1"\n' "$k" >"$T/ed-$k"; chmod +x "$T/ed-$k"; done
E "$T/ed-A" mac >/dev/null 2>&1 & a=$!
E "$T/ed-B" mac >/dev/null 2>&1 & b=$!
wait "$a"; wait "$b"
eq "two concurrent edits both land" "$(plain mac | grep -c '^RACE_')" "2"
# The lock is the kernel's: it goes when its holder goes, however that happens.
hold_lock 60 & h=$!
sleep 1
yes "a held lock is seen as busy" lock_busy
out="$(printf 'x' | FASTSECRETS_LOCK_WAIT=2 "$FS" set BLOCKED --scope mac 2>&1)"; r=$?
eq "an edit waits for the lock and then gives up" "$r" "1"
has "and says nothing changed" "$out" "nothing changed"
no "it did not write" S get BLOCKED
FASTSECRETS_LOCK_WAIT=2 "$FS" load --no-pull >/dev/null 2>&1; r=$?
eq "a load takes the same lock: it will not run beside an edit" "$r" "1"
kill -9 "$h" 2>/dev/null; wait "$h" 2>/dev/null
no "a holder killed outright leaves no lock behind" lock_busy
yes "and the next edit runs at once" bash -c "printf 'ok' | FASTSECRETS_LOCK_WAIT=2 '$FS' set AFTERLOCK --scope mac"
for i in 1 2 3 4 5 6; do ( printf 'v%s' "$i" | S set "MANY_$i" --scope mac >/dev/null 2>&1 ) & done; wait
eq "six edits started together all land" "$(plain mac | grep -c '^MANY_')" "6"
rm -f "$FASTSECRETS_DIR/.edit.lock"; mkdir "$FASTSECRETS_DIR/.edit.lock"
yes "a lock directory left by version 1 is cleared" bash -c "printf 'ok' | '$FS' set OLDLOCK --scope mac"
# A scope this machine should read and cannot is fatal, not "someone else's".
cp "$FASTSECRETS_DIR/store/mac.env.age" "$T/mac.bak"; printf 'garbage' >"$FASTSECRETS_DIR/store/mac.env.age"
out="$(S load --no-pull 2>&1)"; r=$?
eq "a corrupt scope stops the load" "$r" "1"
has "and it says which" "$out" "scope mac should decrypt"
cp "$T/mac.bak" "$FASTSECRETS_DIR/store/mac.env.age"
# The default backend is age on every OS: with FASTSECRETS_BACKEND unset, load must not reach the
# keychain (security is a failing stub in this sandbox, so a keychain attempt would fail the load).
yes "with no backend set, load keeps nothing in the keychain" env -u FASTSECRETS_BACKEND "$FS" load --no-pull

# ---- the access log ----
log="$(cat "$T/state/access.log")"
has "reads are logged" "$log" "$(printf 'get\tALPHA')"
has "writes are logged" "$log" "$(printf 'set\tSYNCED')"
hasnt "values are never logged" "$log" "alpha-NEW"
eq "the log is private" "$(ls -l "$T/state/access.log" | cut -c1-10)" "-rw-------"
has "fastsecrets log shows it" "$(S log ALPHA)" "ALPHA"

# ---- help and version ----
for c in init get set rm list load edit run verify login export recovery rekey purge log sync key chip-helper; do
  rc "help for $c exits 0" 0 S help "$c"
done
has "help for chip-helper is the binary's" "$(S help chip-helper)" "usage: fastsecrets chip-helper"
has "help for rekey is the binary's" "$(S help rekey)" "usage: fastsecrets rekey"
has "help lists chip-helper" "$(S help)" "chip-helper on|off|status"
rc "an unknown command is a usage error" 2 S nope
has "version prints" "$(S version)" "fastsecrets "

# ---- the library's calls to the binary ----
# Every hidden operation gets the store, key and state folder the library resolved, for
# that call only: a stand-in binary prints what it was given, and a program the helper
# starts afterwards prints what it inherits.
fake="$T/fake-fs"
printf '#!/bin/sh\nprintf "%%s|%%s|%%s" "${FASTSECRETS_DIR-unset}" "${FASTSECRETS_KEY-unset}" "${FASTSECRETS_STATE_DIR-unset}"\n' >"$fake"
chmod +x "$fake"
libenv() {
  env -u FASTSECRETS_DIR -u FASTSECRETS_KEY -u FASTSECRETS_STATE_DIR HOME="$T/h" "$@" \
    /bin/bash -c '. "$1/_fastsecrets-lib"; fsbin="$2"; _fs _x; printf " / "; "$2"' _ "$BIN" "$fake"
}
d="$T/h/.fastsecrets"
eq "non-default values reach the binary" "$(libenv FASTSECRETS_DIR="$T/d" FASTSECRETS_KEY="$T/k" FASTSECRETS_STATE_DIR="$T/s")" \
  "$T/d|$T/k|$T/s / $T/d|$T/k|$T/s"
eq "all unset: the defaults, and nothing exported" "$(libenv)" "$d/store|$d/key.txt|$d/state / unset|unset|unset"
eq "the store unset" "$(libenv FASTSECRETS_KEY="$T/k" FASTSECRETS_STATE_DIR="$T/s")" "$d/store|$T/k|$T/s / unset|$T/k|$T/s"
eq "the key unset" "$(libenv FASTSECRETS_DIR="$T/d" FASTSECRETS_STATE_DIR="$T/s")" "$T/d|$d/key.txt|$T/s / $T/d|unset|$T/s"
eq "the state folder unset" "$(libenv FASTSECRETS_DIR="$T/d" FASTSECRETS_KEY="$T/k")" "$T/d|$T/k|$d/state / $T/d|$T/k|unset"
# An empty store or key name the caller exported is set to the default where it stands, so
# a program the helper starts inherits the default; the state folder has a name of its own
# in the library (STATE_DIR), so its empty value is passed on as it came.
eq "the store empty" "$(libenv FASTSECRETS_DIR= FASTSECRETS_KEY="$T/k" FASTSECRETS_STATE_DIR="$T/s")" "$d/store|$T/k|$T/s / $d/store|$T/k|$T/s"
eq "the key empty" "$(libenv FASTSECRETS_DIR="$T/d" FASTSECRETS_KEY= FASTSECRETS_STATE_DIR="$T/s")" "$T/d|$d/key.txt|$T/s / $T/d|$d/key.txt|$T/s"
eq "the state folder empty" "$(libenv FASTSECRETS_DIR="$T/d" FASTSECRETS_KEY="$T/k" FASTSECRETS_STATE_DIR=)" "$T/d|$T/k|$d/state / $T/d|$T/k|"
# The folder that holds a call's standard error: private, and gone when the helper ends.
sd="$(_FASTSECRETS_BIN="$fake" /bin/bash -c '. "$1/_fastsecrets-lib"; _fs_start "fastsecrets test"; printf "%s %s" "$(ls -ld "$_fs_d" | cut -c1-10)" "$_fs_d"' _ "$BIN")"
eq "the standard error folder is private" "${sd%% *}" "drwx------"
[ ! -e "${sd#* }" ] && pass || fail "the standard error folder is left behind: ${sd#* }"
rc "a helper with no binary stops" 1 env -u _FASTSECRETS_BIN /bin/bash -c '. "$1/_fastsecrets-lib"; _fs_start "fastsecrets test"' _ "$BIN"
# The kind of key, from its recipient, in the words the commands print.
eq "the kinds of key" "$(/bin/bash -c '. "$1/_fastsecrets-lib"; for r in age1tagpq1x age1pq1x age1x ""; do printf "%s," "$(_key_kind "$r")"; done' _ "$BIN")" \
  "secure-enclave,file,unknown,unknown,"

# A store folder the check before any read cannot enter (here a relative name that starts
# with a dash, which cd takes for an option): one line that says so, then exit 1.
ln -s "$FASTSECRETS_DIR" "$T/-st"
out="$(cd "$T" && FASTSECRETS_DIR=-st S list 2>&1 >/dev/null)"; r=$?
eq "a store folder cd cannot enter: exit 1" "$r" "1"
eq "and one line that says so" "$out" "fastsecrets list: cannot enter the store folder -st"

# No helper runs stock age as a command, by name or by a full path: the decoys catch a PATH
# lookup only. Comments and the FASTSECRETS_BACKEND=age value are left out; a program named
# only through a variable ("$AGE") is not seen.
q="'"
age_cmd="(^|[;&|({\`]|\\\$\\()[[:space:]]*(([^[:space:]]*/)?(!|then|do|else|elif|if|while|until|exec|command|env|time|nohup|xargs)[[:space:]]+)*([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*[[:space:]]+)*[\"$q]?([^[:space:]\"$q;|&()<>]*/)?age(-keygen|-plugin-se)?[\"$q]?([[:space:];&|<>]|\$)"
runs_age() {
  local f
  for f in "$1"/*; do
    [ -f "$f" ] || continue
    sed -e 's/FASTSECRETS_BACKEND=age//g' -e 's/^[[:space:]]*#.*$//' -e 's/[[:space:]]#.*$//' "$f" | grep -nE "$age_cmd" | sed "s|^|${f##*/}:|"
  done
}
eq "no helper runs age, age-keygen or age-plugin-se" "$(runs_age "$BIN")" ""
finish
