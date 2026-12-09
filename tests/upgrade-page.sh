#!/bin/bash
# tests/upgrade-page.sh BINARY - T10: the commands of docs/upgrade-from-0.x.md, as printed,
# against a 0.6.0 test store, then a check that every name arrived with the same value.
#
# The page marks each fenced block: <!-- t10:ID --> on the line before it runs the block,
# <!-- t10-skip: REASON --> leaves it out. A fenced block with neither, an ID this test does
# not know, a missing ID or one used twice fails the test, so the page and the test cannot
# drift. Each block runs as printed with bash -e, in a sandbox: temp HOME, env -i, failing
# stand-ins for launchctl, crontab, security, osascript, pbcopy, pbpaste and sudo, and a
# decoy age-plugin-se that logs any start. The editor blocks run on a pty (tests/bash/pty.py),
# with EDITOR set to a stand-in that copies the text out (old side) or pastes it in (new
# side), since the test cannot type. The shell variables old and new, which the page has the
# reader set, are passed in the environment.
#
# Not run for real:
# - t10:install (curl | sh) needs the network. The test lays out the same side folder from
#   this repository's v0.6.0 tag instead: its helper scripts, flat, as install.sh lays out a
#   0.6.x release, and in place of 0.6.0's binary a small shim that hands off the way 0.6.0's
#   does (v0.6.0:src/handoff.rs). It checks that the block names the same folder and version.
# - The t10-skip blocks (recovery init, sync install).
# The 0.x store is made here with stock age, by its full path. Values are compared inside the
# test and never printed: a failure names the scope and the name only.
#
# Needs FASTSECRETS_TEST_STOCK_BIN, a folder holding stock age and age-keygen (1.3 or newer),
# the tag v0.6.0 (in CI: git fetch --no-tags --depth=1 origin refs/tags/v0.6.0:refs/tags/v0.6.0),
# git, python3, perl and shasum. Fails, never skips, when one is missing.
# ok is always true, so A && ok || bad is the intended if-else.
# The stand-in scripts are written with single-quoted $1 and $0 on purpose.
# shellcheck disable=SC2015,SC2016
set -uo pipefail
export LC_ALL=C # sort puts "Prod" before "all" on every system
[ $# -eq 1 ] || { echo "usage: $0 BINARY" >&2; exit 2; }
R="$(cd "$(dirname "$0")/.." && pwd)"
case "$1" in /*) BINARY="$1" ;; *) BINARY="$PWD/$1" ;; esac
PAGE="$R/docs/upgrade-from-0.x.md"
die() { echo "upgrade-page: $*" >&2; exit 1; }

[ -x "$BINARY" ] || die "no binary at $BINARY"
[ -f "$PAGE" ] || die "no page at docs/upgrade-from-0.x.md"
STOCK="${FASTSECRETS_TEST_STOCK_BIN:-}"
[ -n "$STOCK" ] || die "FASTSECRETS_TEST_STOCK_BIN is not set: it names a folder with stock age and age-keygen"
case "$STOCK" in /*) ;; *) STOCK="$PWD/$STOCK" ;; esac
[ -x "$STOCK/age" ] && [ -x "$STOCK/age-keygen" ] || die "no stock age and age-keygen in FASTSECRETS_TEST_STOCK_BIN"
git -C "$R" cat-file -e v0.6.0:libexec/fastsecrets/fastsecrets-edit 2>/dev/null \
  || die "tag v0.6.0 is not in this checkout (git fetch --no-tags --depth=1 origin refs/tags/v0.6.0:refs/tags/v0.6.0)"
PY="$(command -v python3)" || die "python3 is needed for the pty"

W="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-upgrade-page.XXXXXX")" || die "cannot make a temp folder"
trap 'rm -rf "$W"' EXIT
W="$(cd "$W" && pwd -P)" && [ -n "$W" ] || die "cannot resolve the temp folder"
H="$W/home"
case "$H" in "$W"/*) ;; *) die "HOME would not be in the temp folder" ;; esac
mkdir -p "$H" "$W/tmp" "$W/stubs" "$W/decoys" "$W/blocks" "$W/clip" "$W/eds" "$W/out" "$W/plain" "$W/state06" "$W/new/bin"
# The one git identity this test sets, in its own temp HOME (asserted just above).
printf '[user]\n\tname = fastsecrets test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n' >"$H/.gitconfig"

FAIL=0; PASS=0
ok() { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [upgrade-page] $*" >&2; }

for c in security launchctl crontab osascript pbcopy pbpaste sudo; do
  printf '#!/bin/sh\nprintf "%%s\\n" "${0##*/}" >>"%s/stubs.log"\nexit 1\n' "$W" >"$W/stubs/$c"; chmod +x "$W/stubs/$c"
done
printf '#!/bin/sh\nprintf "%%s\\n" "${0##*/}" >>"%s/decoys.log"\nexit 1\n' "$W" >"$W/decoys/age-plugin-se"
chmod +x "$W/decoys/age-plugin-se"

# Every command starts from env -i. 0.6.0's _need_age appends /opt/homebrew/bin and
# /usr/local/bin to PATH, so stock age comes first and the decoy plugin before it. The 0.6.0
# names are set to the temp HOME's defaults; 1.0.0 uses its own defaults under the same HOME.
E=(env -i HOME="$H" TMPDIR="$W/tmp" PATH="$W/decoys:$STOCK:$W/new/bin:$W/stubs:/usr/bin:/bin"
   SECRETS_DIR="$H/.config/fastsecrets" AGE_KEY="$H/.config/age/key.txt" SECRETS_STATE_DIR="$W/state06"
   SECRETS_BACKEND=age FASTSECRETS_BACKEND=age GIT_CONFIG_NOSYSTEM=1)
[ "$("${E[@]}" /bin/sh -c 'command -v age')" = "$STOCK/age" ] || die "age does not resolve to the stock folder"
[ "$("${E[@]}" /bin/sh -c 'command -v age-keygen')" = "$STOCK/age-keygen" ] || die "age-keygen does not resolve to the stock folder"
[ "$("${E[@]}" /bin/sh -c 'command -v age-plugin-se')" = "$W/decoys/age-plugin-se" ] || die "age-plugin-se does not resolve to the decoy"

# ---- the page's blocks -------------------------------------------------------------------
awk -v dir="$W/blocks" '
  /^ *```/ {
    if (!inb) {
      inb = 1; file = ""
      if (prev ~ /^<!-- t10:[a-z0-9-]+ -->$/) {
        id = prev; sub(/^<!-- t10:/, "", id); sub(/ -->$/, "", id)
        if (seen[id]++) print "twice " id
        file = dir "/" id; printf "" > file
      } else if (prev ~ /^<!-- t10-skip: [^ ].* -->$/) print "skip " NR
      else print "unmarked " NR
    } else { inb = 0; if (file != "") close(file) }
    prev = $0; next
  }
  inb && file != "" { print > file }
  { prev = $0 }
  END { if (inb) print "unclosed" }
' "$PAGE" >"$W/parse.txt"
while read -r what where; do
  case "$what" in
    skip) ok ;;
    unmarked) bad "the fenced block at line $where has no t10 marker" ;;
    twice) bad "the marker t10:$where is used twice" ;;
    unclosed) bad "a fenced block is not closed" ;;
  esac
done <"$W/parse.txt"
KNOWN="scopes install init copy-env recipients paste-env copy-logins paste-logins list-old list-new logins-old logins-new remove-side"
for id in $KNOWN; do [ -f "$W/blocks/$id" ] && ok || bad "the page has no block marked t10:$id"; done
for f in "$W"/blocks/*; do
  [ -e "$f" ] || continue
  case " $KNOWN " in *" ${f##*/} "*) ;; *) bad "the page has a block t10:${f##*/} that this test does not run" ;; esac
done
[ "$FAIL" = 0 ] || { echo "upgrade-page: $FAIL failed (the page and the test do not match)" >&2; exit 1; }

# run ID OUT [VAR=VALUE...]: the block as printed, stdout and stderr to OUT (never shown).
run() { local id="$1" out="$2"; shift 2; "${E[@]}" "$@" /bin/bash -e -c "$(cat "$W/blocks/$id")" >"$out" 2>&1; }
# runpty: the same on a pty, for the editor blocks.
runpty() { local id="$1" out="$2"; shift 2; "${E[@]}" "$@" "$PY" -I "$R/tests/bash/pty.py" -- /bin/bash -e -c "$(cat "$W/blocks/$id")" >"$out" 2>&1; }

# ---- the 1.0.0 side: BINARY in a prefix of its own, with its helper scripts ---------------
cp "$BINARY" "$W/new/bin/fastsecrets" && chmod 755 "$W/new/bin/fastsecrets"
"${E[@]}" "$W/new/bin/fastsecrets" setup-libexec >/dev/null 2>"$W/out/setup" || die "setup-libexec failed: $(tail -1 "$W/out/setup")"
# No chip helper in this prefix: init must make a key file on a Mac too.
[ -z "$(find "$W/new" -name _fastsecrets-chip)" ] || die "a chip helper is in the test prefix"

# ---- the 0.x store, made with stock age ---------------------------------------------------
O="$H/.config/fastsecrets"; P="$W/plain"
mkdir -p "$O/recipients" "$O/store" "$H/.config/age"
"$STOCK/age-keygen" -o "$H/.config/age/key.txt" 2>/dev/null || die "age-keygen failed"
pub="$("$STOCK/age-keygen" -y "$H/.config/age/key.txt")" || die "age-keygen -y failed"
for s in all Prod; do printf '# test machine (0.x key)\n%s\n' "$pub" >"$O/recipients/$s.txt"; done
# Dummy values only. A run-only mark, a time limit far in the future, values with = and spaces.
{ echo '# all scope. One KEY=value per line. Single-line values only.'
  echo 'ALPHA_TOKEN=t10-alpha-not-a-secret'
  echo '#@runonly BETA_KEY'
  echo 'BETA_KEY=t10-beta=with=equals'
  echo '#@expires GAMMA_TEMP 4102444800'
  echo 'GAMMA_TEMP=t10 gamma with spaces'; } >"$P/all.env"
{ echo '# all scope logins. Tab-separated: name, username, password, url, note.'
  printf 'example.com\tt10user\tt10-pass-not-real\thttps://example.com/login\tt10 note\n'; } >"$P/all.logins"
{ echo 'PROD_DB_URL=postgres://t10:not-a-password@localhost:5432/app'
  echo 'PROD_FLAG=on'; } >"$P/Prod.env"
for f in all.env all.logins Prod.env; do
  "$STOCK/age" -R "$O/recipients/${f%%.*}.txt" -o "$O/store/$f.age" "$P/$f" || die "stock age could not encrypt $f"
done
{ "${E[@]}" git -C "$O" init -q && "${E[@]}" git -C "$O" add -A && "${E[@]}" git -C "$O" commit -q -m "0.x test store"; } \
  || die "cannot commit the 0.x test store"

# ---- the notice and its link, before any 1.0.0 store ---------------------------------------
"${E[@]}" "$W/new/bin/fastsecrets" list >"$W/out/notice" 2>&1 && bad "list with no 1.0.0 store exited 0" || ok
url="$(grep -o 'https://github.com/abe238/fastsecrets/blob/main/[^ ]*' "$W/out/notice" | head -1)"
if [ -n "$url" ]; then
  ok
  [ -f "$R/${url#https://github.com/abe238/fastsecrets/blob/main/}" ] && ok || bad "the notice links $url, which is not a file in this tree"
  [ "${url##*/blob/main/}" = docs/upgrade-from-0.x.md ] && ok || bad "the notice links $url, not this page"
else
  bad "no 0.x notice with a link before the 1.0.0 store exists"
fi

# ---- step 1: the scope names ----------------------------------------------------------------
run scopes "$W/out/scopes" && ok || bad "t10:scopes failed"
scopes="$(sed -n 's/\.txt$//p' "$W/out/scopes" | sort | tr '\n' ' ')"
[ "$scopes" = "Prod all " ] && ok || bad "t10:scopes listed '$scopes', want 'Prod all '"

# ---- step 2: the side folder, from the tag (the install block needs the network) -----------
grep -q -- '--prefix ~/fastsecrets-0.6.0 ' "$W/blocks/install" && grep -q -- '--version v0.6.0' "$W/blocks/install" \
  && ok || bad "t10:install does not name ~/fastsecrets-0.6.0 and v0.6.0, where this test puts 0.6.0"
S="$H/fastsecrets-0.6.0"
mkdir -p "$S/bin" && git -C "$R" archive v0.6.0 libexec/fastsecrets | tar -x -C "$S" || die "cannot lay out 0.6.0 from the tag"
cat >"$S/bin/fastsecrets" <<'EOF'
#!/bin/bash
# A stand-in for 0.6.0's binary, for the upgrade page test: its hand-off and nothing else
# (v0.6.0:src/handoff.rs): the helper next to the canonical executable, delete and remove
# as rm.
d="$(cd "$(dirname "$0")" && pwd -P)/../libexec/fastsecrets"
c="${1:-help}"; [ $# -gt 0 ] && shift
case "$c" in delete|remove) c=rm ;; esac
[ -f "$d/fastsecrets-$c" ] || { echo "fastsecrets $c: not in the 0.6.0 stand-in" >&2; exit 1; }
exec "$d/fastsecrets-$c" "$@"
EOF
chmod 755 "$S/bin/fastsecrets"
"${E[@]}" "$S/bin/fastsecrets" list >/dev/null 2>"$W/out/sanity" || die "0.6.0 cannot read the 0.x test store: $(tail -1 "$W/out/sanity")"

# ---- step 3: the 1.0.0 store ---------------------------------------------------------------
run init "$W/out/init" && ok || bad "t10:init failed: $(tail -1 "$W/out/init")"
grep -q '^AGE-SECRET-KEY-PQ-1' "$H/.fastsecrets/key.txt" 2>/dev/null && ok || bad "init made no post-quantum key file"

# ---- step 4: each scope, all first ---------------------------------------------------------
NEWSTORE="$H/.fastsecrets/store/store"
for old in all Prod; do
  new="$(printf '%s' "$old" | tr "[:upper:]" "[:lower:]")"
  for kind in env logins; do
    clip="$W/clip/$old.$kind"
    printf '#!/bin/sh\ncp "$1" "%s"\n' "$clip" >"$W/eds/copy-$old-$kind"
    printf '#!/bin/sh\ncat "%s" >"$1"\n' "$clip" >"$W/eds/paste-$old-$kind"
    chmod +x "$W/eds/copy-$old-$kind" "$W/eds/paste-$old-$kind"
    runpty "copy-$kind" "$W/out/copy-$old-$kind" old="$old" new="$new" EDITOR="$W/eds/copy-$old-$kind" \
      && ok || bad "t10:copy-$kind failed for $old: $(tail -1 "$W/out/copy-$old-$kind")"
    grep -q 'no changes' "$W/out/copy-$old-$kind" && ok || bad "0.6.0's edit did not report no changes for $old ($kind)"
    if [ -f "$P/$old.$kind" ]; then
      cmp -s "$clip" "$P/$old.$kind" && ok || bad "the text copied from $old ($kind) is not the 0.x plaintext"
    fi
    if [ "$kind" = env ]; then
      run recipients "$W/out/recipients-$old" old="$old" new="$new" && ok || bad "t10:recipients failed for $new"
    fi
    # The page: a side with only comment lines has nothing to move, skip that paste.
    if grep -q -v -e '^#' -e '^$' "$clip" 2>/dev/null; then
      runpty "paste-$kind" "$W/out/paste-$old-$kind" old="$old" new="$new" EDITOR="$W/eds/paste-$old-$kind" \
        && ok || bad "t10:paste-$kind failed for $new: $(tail -1 "$W/out/paste-$old-$kind")"
      "${E[@]}" "$W/new/bin/fastsecrets" _decrypt "$NEWSTORE/$new.$kind.age" 2>/dev/null | cmp -s - "$P/$old.$kind" \
        && ok || bad "the 1.0.0 store's $new ($kind) does not hold the 0.x text"
    else
      [ ! -f "$P/$old.$kind" ] && ok || bad "the old side showed nothing for $old ($kind), which has values"
      [ ! -e "$NEWSTORE/$new.$kind.age" ] && ok || bad "a $new $kind file was written from an empty side"
    fi
  done
done
# The names exactly as committed: on a Mac the disk ignores case, so a write to Prod would
# land in prod's file and every read above would pass.
files="$("${E[@]}" git -C "$H/.fastsecrets/store" ls-files recipients store | tr '\n' ' ')"
[ "$files" = "recipients/all.txt recipients/prod.txt store/all.env.age store/all.logins.age store/prod.env.age " ] \
  && ok || bad "the 1.0.0 store holds '$files'"
[ -z "$("${E[@]}" git -C "$H/.fastsecrets/store" status --porcelain)" ] && ok || bad "the 1.0.0 store has changes that were not committed"

# Every name, read back with 1.0.0's get, against the 0.x value. Never printed.
for old in all Prod; do
  new="$(printf '%s' "$old" | tr "[:upper:]" "[:lower:]")"
  while IFS= read -r line; do
    case "$line" in ''|'#'*) continue ;; esac
    name="${line%%=*}"; want="${line#*=}"
    got="$("${E[@]}" "$W/new/bin/fastsecrets" get "$name" 2>/dev/null)" || { bad "get $name (scope $new) failed"; continue; }
    [ "$got" = "$want" ] && ok || bad "get $name (scope $new) does not give the 0.x value"
  done <"$P/$old.env"
done
unset got want

# ---- step 5: the lists, old and new ---------------------------------------------------------
for b in list-old list-new logins-old logins-new; do
  run "$b" "$W/out/$b" && ok || bad "t10:$b failed: $(tail -1 "$W/out/$b")"
done
# The same rows, the scope names as the page renames them (lowercase). The scope is column 2
# of list (NAME SCOPE RUN_ONLY EXPIRES) and column 4 of login list (NAME USERNAME URL SCOPE).
rows() { awk -v c="$2" 'NR > 1 { $c = tolower($c); print }' "$1" | sort; }
[ "$(rows "$W/out/list-old" 2)" = "$(rows "$W/out/list-new" 2)" ] && ok || bad "list differs between the old and the new side"
[ "$(rows "$W/out/logins-old" 4)" = "$(rows "$W/out/logins-new" 4)" ] && ok || bad "login list differs between the old and the new side"
[ "$(awk 'NR > 1' "$W/out/list-new" | wc -l | tr -d ' ')" = 5 ] && ok || bad "the new list does not show the 5 names"
[ "$(awk 'NR > 1' "$W/out/logins-new" | wc -l | tr -d ' ')" = 1 ] && ok || bad "the new login list does not show the 1 login"
# The run-only mark and the time limit came along with the text.
[ "$(awk '$1 == "BETA_KEY" { print $3 }' "$W/out/list-new")" = yes ] && ok || bad "BETA_KEY lost its run-only mark"
[ "$(awk '$1 == "GAMMA_TEMP" { print (NF >= 4) }' "$W/out/list-new")" = 1 ] && ok || bad "GAMMA_TEMP lost its time limit"
[ "$(awk '$1 == "ALPHA_TOKEN" { print NF }' "$W/out/list-new")" = 3 ] && ok || bad "ALPHA_TOKEN shows a time limit it never had"

# ---- step 9: the side copy goes ------------------------------------------------------------
run remove-side "$W/out/remove-side" && ok || bad "t10:remove-side failed"
[ ! -e "$S" ] && ok || bad "t10:remove-side left ~/fastsecrets-0.6.0"

[ ! -s "$W/stubs.log" ] && ok || bad "a stand-in ran: $(sort -u "$W/stubs.log" | tr '\n' ' ')"
[ ! -s "$W/decoys.log" ] && ok || bad "the decoy age-plugin-se ran"

echo "upgrade-page: $PASS passed, $FAIL failed (not run: t10:install, replaced by the tag fixture; $(grep -c '^skip ' "$W/parse.txt") t10-skip blocks)"
[ "$FAIL" = 0 ]
