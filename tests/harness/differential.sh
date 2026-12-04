#!/bin/bash
# differential.sh BIN - DESIGN.md section 7.2: compare fastsecrets against the bash oracle.
#
# Builds a temp HOME, temp stores (made with the age CLI), temp keys and separate temp
# state dirs for the oracle and for BIN. Oracle: SECRETS_BACKEND=age libexec/fastsecrets/fastsecrets-get NAME
# (multi-name oracle = one bash call per name, expected output NAME=value lines). For every
# case the exit code and the sha256 of stdout are compared separately; one PASS/FAIL line
# per case, then a total. Exit 0 only if nothing failed.
#
# Runs the matrix with an X25519 key, and on macOS again with a temporary Secure Enclave
# key when age-plugin-se is installed and FASTSECRETS_TEST_SYSTEM=1. Values are dummy and are never printed: only exit
# codes and hash prefixes. stderr of both tools goes to files in the temp dir.
#
# Safety: sandbox only. Every tool call runs under env -i with a temp HOME and explicit
# paths; nothing outside the temp dir is read, listed or snapshotted.
#
# Environment: SFDIFF_TMPDIR (base for the temp dir, default $TMPDIR), SFDIFF_KEEP=1 keeps
# the temp dir, SFDIFF_ORACLE overrides the oracle path.

# A && B || fail is intended throughout: fail when either step fails.
# shellcheck disable=SC2015
set -uo pipefail
LC_ALL=C; export LC_ALL
umask 077

[ $# -eq 1 ] || { echo "usage: $0 BIN" >&2; exit 2; }
case "$1" in /*) BIN="$1" ;; *) BIN="$PWD/$1" ;; esac
[ -x "$BIN" ] && [ -f "$BIN" ] || { echo "differential: not an executable file: $BIN" >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
ORACLE="${SFDIFF_ORACLE:-$REPO/libexec/fastsecrets/fastsecrets-get}"
[ -x "$ORACLE" ] || { echo "differential: oracle not found: $ORACLE" >&2; exit 2; }
# shellcheck source=lib-fixture.sh
. "$HERE/lib-fixture.sh"

TOOLPATH="/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin"
PATH="$TOOLPATH:$PATH"; export PATH
for t in age age-keygen perl; do
  command -v "$t" >/dev/null 2>&1 || { echo "differential: needs $t" >&2; exit 2; }
done
OS="$(uname -s)"
USER_NAME="$(id -un)"

TMPBASE="${SFDIFF_TMPDIR:-${TMPDIR:-/tmp}}"
TMP="$(mktemp -d "${TMPBASE%/}/sfdiff.XXXXXX")" || exit 2
cleanup() {
  if [ "${SFDIFF_KEEP:-}" = 1 ]; then echo "kept: $TMP" >&2; return; fi
  chmod -R u+rwX "$TMP" 2>/dev/null; rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
CWD="$TMP/cwd"; mkdir -p "$CWD"; cd "$CWD" || exit 2

PASSN=0; FAILN=0; SKIPN=0
pass() { PASSN=$((PASSN+1)); printf 'PASS  %s\n' "$1"; }
fail() { FAILN=$((FAILN+1)); printf 'FAIL  %s\n' "$1"; }
skip() { SKIPN=$((SKIPN+1)); printf 'SKIP  %s\n' "$1"; }

# ---- running the tools -----------------------------------------------------------------
# Context, set per section: CTX_DIR, CTX_KEY (SECRETS_DIR, AGE_KEY), O_STATE/B_STATE,
# O_HOME/B_HOME, EMPTY_MODE=1 (all path vars set to the empty string instead), EXTRA_ENV.
EMPTY_MODE=0
EXTRA_ENV=()
ENVV=()
tool_env() {  # STATE HOME -> ENVV
  ENVV=(HOME="$2" PATH="$TOOLPATH" USER="$USER_NAME" SECRETS_BACKEND=age)
  if [ "$EMPTY_MODE" = 1 ]; then
    ENVV+=(SECRETS_DIR= AGE_KEY= SECRETS_STATE_DIR= XDG_STATE_HOME=)
  else
    ENVV+=(SECRETS_DIR="$CTX_DIR" AGE_KEY="$CTX_KEY" SECRETS_STATE_DIR="$1")
  fi
  ENVV+=(${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"})
}

# oracle_run NAME... -> $TMP/o.out, O_RC. Multi-name: one oracle call per name; all found
# gives NAME=value lines, any invalid name gives 2, anything else 1, with empty output.
oracle_run() {
  tool_env "$O_STATE" "$O_HOME"
  if [ $# -le 1 ]; then
    env -i "${ENVV[@]}" "$ORACLE" "$@" >"$TMP/o.out" 2>"$TMP/o.err"; O_RC=$?
    return 0
  fi
  local n rc bad2=0 bad1=0
  : >"$TMP/o.multi"
  for n in "$@"; do
    env -i "${ENVV[@]}" "$ORACLE" "$n" >"$TMP/o.one" 2>"$TMP/o.err"; rc=$?
    case "$rc" in
      0) { printf '%s=' "$n"; cat "$TMP/o.one"; printf '\n'; } >>"$TMP/o.multi" ;;
      2) bad2=1 ;;
      *) [ "$bad1" != 0 ] || bad1="$rc" ;;
    esac
  done
  if [ "$bad2" = 1 ]; then O_RC=2; : >"$TMP/o.out"
  elif [ "$bad1" != 0 ]; then O_RC="$bad1"; : >"$TMP/o.out"
  else O_RC=0; cp "$TMP/o.multi" "$TMP/o.out"; fi
}

bin_run() {  # NAME... -> $TMP/b.out, B_RC
  tool_env "$B_STATE" "$B_HOME"
  env -i "${ENVV[@]}" "$BIN" get "$@" >"$TMP/b.out" 2>"$TMP/b.err"; B_RC=$?
}

# oracle_ok LABEL WANT: the oracle must give the declared exit code, and non-empty output
# when WANT is 0. Otherwise the fixture or the environment is broken and an agreement
# between the two tools would prove nothing.
oracle_ok() {
  if [ "$O_RC" != "$2" ] || { [ "$2" = 0 ] && [ ! -s "$TMP/o.out" ]; }; then
    fail "$1 (oracle sanity: want exit $2, oracle gave $O_RC, stdout $(wc -c <"$TMP/o.out" | tr -d ' ') bytes)"
    return 1
  fi
}

# compare LABEL NAME...: run BIN and compare with the oracle result already in $TMP/o.out.
compare() {
  local label="$1" os bs
  shift
  bin_run "$@"
  os="$(fx_sha "$TMP/o.out")"; bs="$(fx_sha "$TMP/b.out")"
  if [ "$O_RC" = "$B_RC" ] && [ "$os" = "$bs" ]; then
    pass "$label"
  else
    fail "$label: exit oracle=$O_RC bin=$B_RC; stdout sha256 oracle=${os:0:12} bin=${bs:0:12}"
  fi
}

# check ID WANT NAME...: one BIN run, index left as it is.
check() {
  local id="[$MX] $1" want="$2"
  shift 2
  oracle_run "$@"
  oracle_ok "$id" "$want" || return 0
  compare "$id" "$@"
}

# check_cw ID WANT NAME...: oracle once, then BIN cold (index removed) and warm.
check_cw() {
  local id="[$MX] $1" want="$2"
  shift 2
  oracle_run "$@"
  oracle_ok "$id" "$want" || return 0
  rm -f "$B_STATE/fast-index"
  compare "$id (cold)" "$@"
  compare "$id (warm)" "$@"
}

# The index exists only on macOS (DESIGN.md section 5); on Linux these assertions skip.
idx_should_exist() {
  local f="$B_STATE/fast-index" m
  if [ "$OS" != Darwin ]; then skip "[$MX] $1 (no index on $OS)"; return; fi
  if [ ! -f "$f" ]; then fail "[$MX] $1: no fast-index after a clean cold scan"; return; fi
  m="$(perl -e 'printf "%o", (stat $ARGV[0])[2] & 07777' "$f")"
  if [ "$m" = 600 ]; then pass "[$MX] $1"; else fail "[$MX] $1: fast-index mode $m, want 600"; fi
}
idx_should_be_absent() {
  if [ "$OS" != Darwin ]; then skip "[$MX] $1 (no index on $OS)"; return; fi
  if [ -e "$B_STATE/fast-index" ]; then fail "[$MX] $1: fast-index written during a transient failure"
  else pass "[$MX] $1"; fi
}

# ---- the matrix ------------------------------------------------------------------------
run_matrix() {
  MX="$1"
  local M="$TMP/$MX" ours other extra n
  mkdir -p "$M/home"
  echo "== matrix: $MX"
  fx_keygen "$MX" "$M/key.txt" && fx_keygen "$MX" "$M/other.txt" || { fail "[$MX] key generation"; return; }
  ours="$(fx_recipient "$M/key.txt")" && other="$(fx_recipient "$M/other.txt")" || { fail "[$MX] recipients"; return; }
  extra=""
  if [ "$MX" = se ]; then  # b gets mixed stanza types: X25519 + other SE + ours
    age-keygen -o "$M/x.txt" >/dev/null 2>&1 && extra="$(fx_recipient "$M/x.txt")" || { fail "[$MX] extra key"; return; }
  fi
  fx_main_store "$M/main" "$ours" "$other" "$extra" || { fail "[$MX] building the main store"; return; }

  O_HOME="$M/home"; B_HOME="$M/home"
  O_STATE="$M/ostate"; B_STATE="$M/bstate"
  CTX_DIR="$M/main"; CTX_KEY="$M/key.txt"
  EMPTY_MODE=0; EXTRA_ENV=()

  # 7.2 cases on the main store, each cold and warm.
  check_cw found 0 SFT_FOUND_A
  check_cw found-in-multi-recipient-scope 0 SFT_FOUND_B
  check_cw not-found 1 SFT_MISSING_ZZ
  for n in "" 1ABC A-B "A B" "$(printf 'Stra\303\237e')" 'A\102' SFT_X= -x; do
    check_cw "invalid-name '$n'" 2 "$n"
  done
  check_cw duplicate-across-scopes 1 SFT_DUP_X
  check_cw duplicate-one-empty 1 SFT_DUP_EMPTY
  check_cw duplicate-both-empty 1 SFT_DUP_BOTH_EMPTY
  check_cw duplicate-only-in-unreadable-scope 0 SFT_DUP_OTHER
  check_cw duplicate-only-in-dotfile-scope 0 SFT_DUP_HIDDEN
  check_cw two-lines-in-one-scope 0 SFT_TWO_LINES
  check_cw expired 1 SFT_EXP_PAST
  check_cw not-expired 0 SFT_EXP_FUTURE
  check_cw nonnumeric-then-numeric-expiry 0 SFT_EXP_NONNUM
  check_cw indented-expiry 1 SFT_EXP_INDENT
  check_cw expiry-extra-fields 1 SFT_EXP_EXTRA
  check_cw expiry-zero 1 SFT_EXP_ZERO
  check_cw expiry-of-longer-name-ignored 0 SFT_EXP_PREFIX
  check_cw expiry-in-other-scope-ignored 0 SFT_EXP_OTHER_SCOPE
  check_cw empty-value 1 SFT_EMPTY_VAL
  check_cw value-with-equals 0 SFT_V_EQ
  check_cw value-with-spaces 0 SFT_V_SPACE
  check_cw value-with-cr 0 SFT_V_CR
  check_cw value-utf8 0 SFT_V_UTF8
  check_cw value-non-utf8 0 SFT_V_BIN
  check_cw value-with-nul 0 SFT_V_NUL
  check_cw value-only-nul 1 SFT_V_NULONLY
  check_cw value-with-tab 0 SFT_V_TAB
  check_cw value-1MB 0 SFT_V_BIG
  check_cw last-line-without-newline 0 SFT_LAST_NO_NL
  check_cw prefix-collision 0 SFT_PREFIX
  check_cw space-before-equals 1 SFT_SPACEY
  check_cw leading-space 1 SFT_LEADSP
  check_cw commented-line 1 SFT_COMMENTED
  check_cw scope-not-for-this-key 1 SFT_OTHER_ONLY
  check_cw dotfile-scope-ignored 1 SFT_HIDDEN_ONLY
  check_cw non-env-age-file-ignored 1 SFT_BAK_ONLY
  check_cw plaintext-file-ignored 1 SFT_README_ONLY
  check_cw multi-all-found 0 SFT_FOUND_A SFT_FOUND_B SFT_FOUND_A
  check_cw multi-binary-values 0 SFT_V_NUL SFT_V_BIN SFT_V_CR SFT_V_BIG
  check_cw multi-one-missing 1 SFT_FOUND_A SFT_MISSING_ZZ
  check_cw multi-one-expired 1 SFT_FOUND_A SFT_EXP_PAST
  check_cw multi-one-duplicate 1 SFT_FOUND_A SFT_DUP_X
  check_cw multi-one-invalid 2 SFT_FOUND_A 1ABC
  check_cw multi-missing-and-invalid 2 SFT_MISSING_ZZ A-B
  # Run-only (#@runonly NAME): a person's shell reads it; an agent's shell gets exit 1 and
  # nothing on stdout, by the same field rules as #@expires.
  check_cw run-only-person 0 SFT_RO
  check_cw run-only-indented-person 0 SFT_RO_INDENT
  check_cw run-only-expired-person 1 SFT_RO_EXPIRED
  EXTRA_ENV=(SECRETS_AGENT=1)
  check_cw run-only-agent 1 SFT_RO
  check_cw run-only-indented-agent 1 SFT_RO_INDENT
  check_cw run-only-cr-is-another-name-agent 0 SFT_RO_CR
  check_cw run-only-of-longer-name-ignored-agent 0 SFT_RO_PREFIX
  check_cw run-only-in-other-scope-ignored-agent 0 SFT_EXP_OTHER_SCOPE
  check_cw run-only-expired-agent 1 SFT_RO_EXPIRED
  check_cw run-only-plain-name-agent 0 SFT_FOUND_A
  check_cw multi-one-run-only-agent 1 SFT_FOUND_A SFT_RO
  check_cw multi-no-run-only-agent 0 SFT_FOUND_A SFT_RO_CR SFT_FOUND_B
  EXTRA_ENV=()

  # Other stores.
  mkdir -p "$M/none/store" "$M/emptystore/store" "$M/nostore"
  cp "$M/main/store/other.env.age" "$M/none/store/"
  CTX_DIR="$M/none"; check_cw no-readable-scope 1 SFT_FOUND_A
  CTX_DIR="$M/emptystore"; check_cw empty-store-dir 1 SFT_FOUND_A
  CTX_DIR="$M/nostore"; check_cw missing-store 1 SFT_FOUND_A
  CTX_DIR="$M/does-not-exist"; check_cw missing-secrets-dir 1 SFT_FOUND_A
  CTX_DIR="$M/main"; CTX_KEY="$M/no-key.txt"; check_cw missing-key-file 1 SFT_FOUND_A
  # Extra (not in the 7.2 list): key file holding the other identity first, then ours.
  cat "$M/other.txt" "$M/key.txt" >"$M/key2.txt"
  CTX_KEY="$M/key2.txt"
  if [ "$MX" = se ]; then
    # Two Secure Enclave identities are not read natively (DESIGN.md section 4). Without
    # SECRETS_FAST_AGE the read fails closed: exit 1, nothing printed, the variable named on
    # stderr. With it, BIN hands the files to exactly that age binary and must match the oracle.
    rm -f "$B_STATE/fast-index"
    bin_run SFT_FOUND_A
    if [ "$B_RC" = 1 ] && [ ! -s "$TMP/b.out" ] && grep -q SECRETS_FAST_AGE "$TMP/b.err"; then
      pass "[$MX] extra: two-identities fail closed without SECRETS_FAST_AGE"
    else
      fail "[$MX] extra: two-identities fail closed without SECRETS_FAST_AGE: exit $B_RC, stdout $(wc -c <"$TMP/b.out" | tr -d ' ') bytes"
    fi
    EXTRA_ENV=("SECRETS_FAST_AGE=$(command -v age)")
  fi
  check_cw "extra: two-identities found" 0 SFT_FOUND_A
  check_cw "extra: two-identities now-duplicate" 1 SFT_DUP_OTHER
  check_cw "extra: two-identities other-scope" 0 SFT_OTHER_ONLY
  EXTRA_ENV=()
  CTX_KEY="$M/key.txt"

  # Empty env vars = unset: each tool gets its own temp HOME holding the default layout,
  # so its default state dir is separate too. Names are SFT_* and exist in no real store.
  local h
  for h in "$M/eh-oracle" "$M/eh-bin"; do
    mkdir -p "$h/.config/fastsecrets" "$h/.config/age"
    cp -R "$M/main/store" "$h/.config/fastsecrets/store"
    cp "$M/key.txt" "$h/.config/age/key.txt"
  done
  EMPTY_MODE=1; O_HOME="$M/eh-oracle"; B_HOME="$M/eh-bin"; B_STATE="$M/eh-bin/.local/state/fastsecrets"
  check_cw empty-env-vars-found 0 SFT_FOUND_A
  check_cw empty-env-vars-missing 1 SFT_MISSING_ZZ
  check_cw empty-env-vars-nul 0 SFT_V_NUL
  EMPTY_MODE=0; O_HOME="$M/home"; B_HOME="$M/home"

  run_index_cases "$M" "$ours"
  run_access_log_cases "$M"
}

# ---- index cases (DESIGN.md section 5) --------------------------------------------------
run_index_cases() {
  local M="$1" ours="$2" S="$1/idx/store"
  mkdir -p "$S"
  fx_scope "$S/s1.env.age" idx1 "$ours" && fx_scope "$S/s2.env.age" idx2 "$ours" || { fail "[$MX] index store"; return; }
  cp "$M/key.txt" "$M/idxkey.txt"
  CTX_DIR="$M/idx"; CTX_KEY="$M/idxkey.txt"
  O_STATE="$M/ostate-idx"; B_STATE="$M/bstate-idx"
  mkdir -p "$B_STATE"; chmod 700 "$B_STATE"

  rm -f "$B_STATE/fast-index"
  check index-cold-scan 0 SFT_IDX_A
  idx_should_exist index-written-after-clean-cold-scan
  check index-valid 0 SFT_IDX_A
  check index-valid-other-scope 0 SFT_IDX_B
  check index-valid-missing 1 SFT_MISSING_ZZ
  check index-valid-multi 0 SFT_IDX_B SFT_IDX_A

  fx_scope "$S/s1.env.age" idx1b "$ours" || { fail "[$MX] re-encrypt s1"; return; }
  check index-stale-changed-value 0 SFT_IDX_A
  check index-stale-new-name 0 SFT_IDX_NEW
  fx_scope "$S/s1.env.age" idx1c "$ours" && fx_scope "$S/s2.env.age" idx2b "$ours" || { fail "[$MX] move name"; return; }
  check index-stale-name-moved-scope 0 SFT_IDX_B

  fx_scope "$S/s3.env.age" idx3 "$ours" || { fail "[$MX] add s3"; return; }
  check index-scope-added-new-name 0 SFT_IDX_C
  check index-scope-added-now-duplicate 1 SFT_IDX_A
  rm -f "$S/s3.env.age"
  check index-scope-removed-name-gone 1 SFT_IDX_C
  check index-scope-removed-no-longer-duplicate 0 SFT_IDX_A

  # Tampers that must be rejected (DESIGN.md 5: unparseable index = full scan). Body edits
  # that still parse may legitimately cause a wrong "not found", so they are not tested.
  local t
  for t in random empty first-byte-flipped; do
    check "index-before-tamper-$t" 0 SFT_IDX_A
    case "$t" in
      random) perl -e 'print map { chr int rand 256 } 1 .. 4096' >"$B_STATE/fast-index" ;;
      empty) : >"$B_STATE/fast-index" ;;
      first-byte-flipped)
        if [ ! -s "$B_STATE/fast-index" ]; then skip "[$MX] index-tampered-$t (no index to flip)"; continue; fi
        perl -e 'open my $f, "+<", $ARGV[0] or die; my $c; read $f, $c, 1; seek $f, 0, 0;
                 print $f chr(ord($c) ^ 1); close $f' "$B_STATE/fast-index" ;;
    esac
    check "index-tampered-$t" 0 SFT_IDX_A
    check "index-tampered-$t-other-scope" 0 SFT_IDX_B
    check "index-tampered-$t-missing" 1 SFT_MISSING_ZZ
  done

  rm -f "$B_STATE/fast-index"
  check index-deleted 0 SFT_IDX_A
  printf '# comment added to the key file\n' >>"$M/idxkey.txt"
  check index-key-file-changed 0 SFT_IDX_A

  # Transient failure does not poison: s1 (holds SFT_IDX_A) unreadable during a cold read.
  rm -f "$B_STATE/fast-index"
  chmod 000 "$S/s1.env.age"
  if [ -r "$S/s1.env.age" ]; then
    chmod 600 "$S/s1.env.age"
    skip "[$MX] index-transient-failure (chmod 000 does not block reads here, root?)"
    return
  fi
  check index-transient-read-other-scope 0 SFT_IDX_S2
  check index-transient-name-in-unreadable-scope 1 SFT_IDX_A
  idx_should_be_absent index-not-written-during-transient-failure
  chmod 600 "$S/s1.env.age"
  check index-transient-restored 0 SFT_IDX_A
  check index-transient-restored-warm 0 SFT_IDX_A
  check index-transient-restored-missing 1 SFT_MISSING_ZZ
}

# ---- extra (not in the 7.2 list): access log parity, DESIGN.md section 2 ----------------
# Compares every field except the time and the PPID number: op, name, agent tag, parent
# basename, cwd. Fresh state dirs per variant.
run_access_log_cases() {
  local M="$1" i=0 v
  CTX_DIR="$M/main"; CTX_KEY="$M/key.txt"
  for v in "" "CLAUDECODE=1 CLAUDE_CODE_SESSION_ID=0123456789abcdef" "CODEX_THREAD_ID=abcdefghijklmnop" \
           "SECRETS_AGENT=1" "_SECRETS_AUDIT_OP=run"; do
    i=$((i+1))
    O_STATE="$M/al-o-$i"; B_STATE="$M/al-b-$i"
    # shellcheck disable=SC2206 # word-splitting the variant into VAR=value words is intended
    EXTRA_ENV=($v)
    oracle_run SFT_FOUND_A; oracle_run SFT_MISSING_ZZ; bin_run SFT_FOUND_A; bin_run SFT_MISSING_ZZ
    EXTRA_ENV=()
    local lo lb
    lo="$(perl -F'\t' -lane 'print join "|", @F[1..3], (split /:/, $F[4], 2)[1] =~ s{.*/}{}r, $F[5]' "$O_STATE/access.log" 2>/dev/null)"
    lb="$(perl -F'\t' -lane 'print join "|", @F[1..3], (split /:/, $F[4], 2)[1] =~ s{.*/}{}r, $F[5]' "$B_STATE/access.log" 2>/dev/null)"
    if [ -n "$lo" ] && [ "$lo" = "$lb" ]; then pass "[$MX] extra: access-log fields match (${v:-no agent env})"
    else fail "[$MX] extra: access-log fields differ (${v:-no agent env}): oracle lines=$(printf '%s' "$lo" | grep -c .) bin lines=$(printf '%s' "$lb" | grep -c .)"; fi
  done
  local dm fm
  dm="$(perl -e 'printf "%o", (stat $ARGV[0])[2] & 07777' "$B_STATE" 2>/dev/null)"
  fm="$(perl -e 'printf "%o", (stat $ARGV[0])[2] & 07777' "$B_STATE/access.log" 2>/dev/null)"
  if [ "$dm" = 700 ] && [ "$fm" = 600 ]; then pass "[$MX] extra: state dir 700, access.log 600"
  else fail "[$MX] extra: state dir mode '$dm' access.log mode '$fm', want 700 and 600"; fi
}

# ---- main ------------------------------------------------------------------------------
run_matrix x25519
if [ "$OS" = Darwin ]; then
  if command -v age-plugin-se >/dev/null 2>&1 && [ "${FASTSECRETS_TEST_SYSTEM:-}" = 1 ]; then run_matrix se
  else skip "[se] matrix (needs age-plugin-se and FASTSECRETS_TEST_SYSTEM=1)"; fi
fi

echo "TOTAL: $PASSN passed, $FAILN failed, $SKIPN skipped"
[ "$FAILN" = 0 ]
