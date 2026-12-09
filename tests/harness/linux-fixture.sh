#!/bin/bash
# linux-fixture.sh OUTDIR BIN - a self-contained dummy store for a Linux box that does not
# have the bash side of fastsecrets.
#
# Made here, from the repo and BIN (a fastsecrets binary built from it, which makes the key
# and the store files and which the oracle reads through): a post-quantum key, a dummy
# store (the same scopes differential.sh uses), and expected.tsv holding, per case, the
# exit code and the sha256 of stdout as given by the bash oracle
# (FASTSECRETS_BACKEND=age libexec/fastsecrets/fastsecrets-get; one call per name for
# multi-name cases). DUMMY VALUES ONLY; the key protects nothing real.
#
# On the Linux box:   OUTDIR/run.sh /path/to/fastsecrets [N]
# checks every case, then runs a timing pass with bench.sh (copied alongside).

# A && B || fail is intended: fail when either step fails.
# shellcheck disable=SC2015
set -uo pipefail
LC_ALL=C; export LC_ALL
umask 077

[ $# -eq 2 ] || { echo "usage: $0 OUTDIR BIN" >&2; exit 2; }
OUT="$1"
case "$2" in /*) BIN="$2" ;; *) BIN="$PWD/$2" ;; esac
[ -x "$BIN" ] && [ -f "$BIN" ] || { echo "fixture: not an executable file: $BIN" >&2; exit 2; }
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ]; then
  echo "fixture: $OUT exists and is not empty; refusing to overwrite" >&2; exit 2
fi
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
ORACLE="$REPO/libexec/fastsecrets/fastsecrets-get"
# shellcheck source=lib-fixture.sh
. "$HERE/lib-fixture.sh"
TOOLPATH="/usr/bin:/bin:/usr/sbin:/sbin"
PATH="$TOOLPATH"; export PATH
command -v perl >/dev/null 2>&1 || { echo "fixture: needs perl" >&2; exit 2; }

mkdir -p "$OUT" || exit 2
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/sffix.XXXXXX")" || exit 2
trap 'rm -rf "$WORK"' EXIT
FX_BIN="$BIN"; FX_HOME="$WORK"

fx_keygen pq "$OUT/key.txt" && fx_keygen pq "$WORK/other.txt" || { echo "fixture: keygen failed" >&2; exit 1; }
ours="$(fx_recipient "$OUT/key.txt")" && other="$(fx_recipient "$WORK/other.txt")" || exit 1
fx_main_store "$OUT/secrets" "$ours" "$other" || { echo "fixture: store build failed" >&2; exit 1; }
mkdir -p "$OUT/secrets-none/store"
printf '1\n' >"$OUT/secrets-none/format"  # the store's format file (plan D9)
cp "$OUT/secrets/store/other.env.age" "$OUT/secrets-none/store/"
cp "$HERE/bench.sh" "$OUT/bench.sh"

# id  store  want  names...   (store: secrets | secrets-none | secrets-missing)
CASES='found secrets 0 SFT_FOUND_A
found-multi-recipient secrets 0 SFT_FOUND_B
not-found secrets 1 SFT_MISSING_ZZ
invalid-digit secrets 2 1ABC
invalid-dash secrets 2 A-B
invalid-backslash secrets 2 A\102
duplicate secrets 1 SFT_DUP_X
duplicate-one-empty secrets 1 SFT_DUP_EMPTY
duplicate-only-in-unreadable secrets 0 SFT_DUP_OTHER
two-lines secrets 0 SFT_TWO_LINES
expired secrets 1 SFT_EXP_PAST
not-expired secrets 0 SFT_EXP_FUTURE
nonnumeric-then-numeric-expiry secrets 0 SFT_EXP_NONNUM
indented-expiry secrets 1 SFT_EXP_INDENT
expiry-in-other-scope secrets 0 SFT_EXP_OTHER_SCOPE
empty-value secrets 1 SFT_EMPTY_VAL
value-equals secrets 0 SFT_V_EQ
value-spaces secrets 0 SFT_V_SPACE
value-cr secrets 0 SFT_V_CR
value-utf8 secrets 0 SFT_V_UTF8
value-non-utf8 secrets 0 SFT_V_BIN
value-nul secrets 0 SFT_V_NUL
value-1MB secrets 0 SFT_V_BIG
last-line-no-newline secrets 0 SFT_LAST_NO_NL
prefix-collision secrets 0 SFT_PREFIX
scope-not-for-this-key secrets 1 SFT_OTHER_ONLY
dotfile-scope-ignored secrets 1 SFT_HIDDEN_ONLY
non-env-age-ignored secrets 1 SFT_BAK_ONLY
multi-all-found secrets 0 SFT_FOUND_A SFT_FOUND_B SFT_FOUND_A
multi-binary secrets 0 SFT_V_NUL SFT_V_BIN SFT_V_CR SFT_V_BIG
multi-one-missing secrets 1 SFT_FOUND_A SFT_MISSING_ZZ
multi-one-invalid secrets 2 SFT_FOUND_A 1ABC
no-readable-scope secrets-none 1 SFT_FOUND_A
missing-store secrets-missing 1 SFT_FOUND_A'

oracle() {  # STORE NAME -> stdout, exit code
  env -i HOME="$WORK" PATH="$TOOLPATH" TMPDIR="$WORK" _FASTSECRETS_BIN="$BIN" FASTSECRETS_BACKEND=age FASTSECRETS_DIR="$OUT/$1" \
    FASTSECRETS_KEY="$OUT/key.txt" FASTSECRETS_STATE_DIR="$WORK/state" "$ORACLE" "$2" 2>/dev/null
}

: >"$OUT/expected.tsv"
bad=0
while read -r id store want names; do
  # shellcheck disable=SC2086 # names are space-separated words by construction
  set -- $names
  if [ $# -eq 1 ]; then
    oracle "$store" "$1" >"$WORK/o.out"; rc=$?
  else
    : >"$WORK/o.out"; b2=0; b1=0
    for n in "$@"; do
      oracle "$store" "$n" >"$WORK/one"; r=$?
      case "$r" in
        0) { printf '%s=' "$n"; cat "$WORK/one"; printf '\n'; } >>"$WORK/o.out" ;;
        2) b2=1 ;;
        *) b1=1 ;;
      esac
    done
    if [ "$b2" = 1 ]; then rc=2; : >"$WORK/o.out"; elif [ "$b1" = 1 ]; then rc=1; : >"$WORK/o.out"; else rc=0; fi
  fi
  if [ "$rc" != "$want" ] || { [ "$want" = 0 ] && [ ! -s "$WORK/o.out" ]; }; then
    echo "fixture: oracle sanity failed for $id (want $want, got $rc)" >&2; bad=1
  fi
  printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$store" "$rc" "$(fx_sha "$WORK/o.out")" "$names" >>"$OUT/expected.tsv"
done <<EOF
$CASES
EOF
[ "$bad" = 0 ] || { echo "fixture: not written correctly; do not use $OUT" >&2; exit 1; }

cat >"$OUT/run.sh" <<'RUNNER'
#!/bin/bash
# run.sh BIN [N] - check fastsecrets against expected.tsv (exit code and sha256 of
# stdout per case, values never printed), then a timing pass with bench.sh.
# Needs only bash, perl and sha256sum (or shasum). Dummy store, dummy key.
set -uo pipefail
LC_ALL=C; export LC_ALL
[ $# -ge 1 ] || { echo "usage: $0 BIN [N]" >&2; exit 2; }
case "$1" in /*) BIN="$1" ;; *) BIN="$PWD/$1" ;; esac
N="${2:-300}"
here="$(cd "$(dirname "$0")" && pwd)"
[ -x "$BIN" ] || { echo "run: not executable: $BIN" >&2; exit 2; }
sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum <"$1" | cut -c1-64
  else shasum -a 256 <"$1" | cut -c1-64; fi
}
tmp="$(mktemp -d "${TMPDIR:-/tmp}/sfrun.XXXXXX")" || exit 2
trap 'rm -rf "$tmp"' EXIT
pass=0; fail=0
while IFS="$(printf '\t')" read -r id store rc want names; do
  # shellcheck disable=SC2086 # names are space-separated words by construction
  set -- $names
  env FASTSECRETS_DIR="$here/$store" FASTSECRETS_KEY="$here/key.txt" FASTSECRETS_STATE_DIR="$tmp/state" \
    "$BIN" get "$@" >"$tmp/out" 2>"$tmp/err"; got=$?
  gs="$(sha "$tmp/out")"
  if [ "$got" = "$rc" ] && [ "$gs" = "$want" ]; then pass=$((pass+1)); echo "PASS  $id"
  else fail=$((fail+1)); echo "FAIL  $id: exit want=$rc got=$got; stdout sha256 want=$(printf '%.12s' "$want") got=$(printf '%.12s' "$gs")"; fi
done <"$here/expected.tsv"
echo "TOTAL: $pass passed, $fail failed"
[ "$fail" = 0 ] || { echo "run: correctness failed; timing skipped" >&2; exit 1; }
echo "== timing: one name, warm"
bash "$here/bench.sh" "$BIN" "$here/secrets" "$here/key.txt" "$N" --name SFT_FOUND_A || exit 1
echo "== timing: multi-name (3 names)"
bash "$here/bench.sh" "$BIN" "$here/secrets" "$here/key.txt" "$N" --name SFT_FOUND_A --name SFT_FOUND_B --name SFT_V_UTF8 || exit 1
echo "== timing: 20 concurrent"
bash "$here/bench.sh" "$BIN" "$here/secrets" "$here/key.txt" "$N" --concurrent --name SFT_FOUND_A || exit 1
RUNNER
chmod 755 "$OUT/run.sh" "$OUT/bench.sh"
echo "fixture: wrote $OUT ($(wc -l <"$OUT/expected.tsv" | tr -d ' ') cases). Copy the whole directory; run: $OUT/run.sh BIN"
