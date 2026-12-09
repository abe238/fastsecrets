# shellcheck shell=bash
# lib-fixture.sh - dummy store builder shared by differential.sh and linux-fixture.sh.
# Sourced, never executed. Bash 3.2 compatible. DUMMY VALUES ONLY: nothing here is a
# real secret, and every name starts with SFT_ so it cannot collide with a real store.
#
# Needs: perl, and two names the caller sets: FX_BIN, the fastsecrets binary that makes the
# keys and store files (no age program is run), and FX_HOME, a temp folder of the caller's.

# _fx KEYFILE ARGS...: FX_BIN with HOME, the store and the state folder inside FX_HOME and
# KEYFILE as the key, so it reads nothing outside the caller's temp folder.
_fx() {
  local k="$1"; shift
  env -i HOME="$FX_HOME" PATH=/usr/bin:/bin FASTSECRETS_DIR="$FX_HOME/fx-store" FASTSECRETS_KEY="$k" \
    FASTSECRETS_STATE_DIR="$FX_HOME/fx-state" "$FX_BIN" "$@"
}

# fx_keygen KIND OUT: write a new key file. KIND is pq (a post-quantum file key, the only
# kind the reader reads).
fx_keygen() {
  case "$1" in
    pq) _fx "$2" key new --file >/dev/null 2>&1 ;;
    *) return 2 ;;
  esac
}

# fx_recipient KEYFILE: the public recipient for a key file.
fx_recipient() {
  local p
  p="$(_fx "$1" _pubkey "$1" 2>/dev/null)" || p=""
  [ -n "$p" ] || return 1
  printf '%s' "$p"
}

# fx_plain SCOPE OUT: write the plaintext of a named dummy scope.
fx_plain() {
  perl -e '
    my ($s) = @ARGV;
    my %p;
    $p{a} = "# scope a: dummy values only\n"
      . "SFT_FOUND_A=dummy-alpha-1\n"
      . "SFT_DUP_X=from-a\n"
      . "SFT_DUP_EMPTY=\n"
      . "SFT_DUP_BOTH_EMPTY=\n"
      . "SFT_DUP_OTHER=readable-copy\n"
      . "SFT_DUP_HIDDEN=visible-copy\n"
      . "SFT_TWO_LINES=first\n"
      . "SFT_TWO_LINES=second\n"
      . "#\@expires SFT_EXP_PAST 1000000000\n"
      . "SFT_EXP_PAST=old\n"
      . "SFT_EXP_FUTURE=new\n"
      . "#\@expires SFT_EXP_FUTURE 4102444800\n"
      . "#\@expires SFT_EXP_NONNUM never\n"
      . "#\@expires SFT_EXP_NONNUM 1000000000\n"
      . "SFT_EXP_NONNUM=kept\n"
      . " \t #\@expires SFT_EXP_INDENT 1000000000\n"
      . "SFT_EXP_INDENT=old\n"
      . "#\@expires SFT_EXP_EXTRA 1000000000 extra fields here\n"
      . "SFT_EXP_EXTRA=old\n"
      . "#\@expires SFT_EXP_ZERO 0\n"
      . "SFT_EXP_ZERO=old\n"
      . "#\@expires SFT_EXP_PREFIX_LONG 1000000000\n"
      . "SFT_EXP_PREFIX=kept\n"
      . "SFT_EXP_OTHER_SCOPE=kept\n"
      . "SFT_EMPTY_VAL=\n"
      . "SFT_V_EQ=a=b==c=\n"
      . "SFT_V_SPACE=  spaced value\t \n"
      . "SFT_V_CR=abc\r\n"
      . "SFT_V_UTF8=p\xc3\xa4ssw\xc3\xb6rd \xe2\x9c\x93 \xe6\x97\xa5\n"
      . "SFT_V_BIN=\xff\xfe\x80z\xc3\n"
      . "SFT_V_NUL=a\0b\0\n"
      . "SFT_V_NULONLY=\0\n"
      . "SFT_V_TAB=\tx\n"
      . "SFT_PREFIX_LONG=wrong\n"
      . "SFT_PREFIX=right\n"
      . "SFT_SPACEY =nope\n"
      . " SFT_LEADSP=nope\n"
      . "# SFT_COMMENTED=nope\n"
      . "#\@runonly SFT_RO\n"
      . "SFT_RO=run-only-value\n"
      . "SFT_RO_INDENT=run-only-value\n"
      . " \t #\@runonly\tSFT_RO_INDENT extra fields\n"
      . "#\@runonly SFT_RO_CR\r\n"
      . "SFT_RO_CR=not-run-only\n"
      . "#\@runonly SFT_RO_PREFIX_LONG\n"
      . "SFT_RO_PREFIX=not-run-only\n"
      . "#\@runonly SFT_RO_EXPIRED\n"
      . "#\@expires SFT_RO_EXPIRED 1000000000\n"
      . "SFT_RO_EXPIRED=old\n";
    $p{b} = "SFT_FOUND_B=dummy-bravo-2\n"
      . "SFT_DUP_X=from-b\n"
      . "SFT_DUP_EMPTY=nonempty-b\n"
      . "SFT_DUP_BOTH_EMPTY=\n"
      . "#\@expires SFT_EXP_OTHER_SCOPE 1000000000\n"
      . "#\@runonly SFT_EXP_OTHER_SCOPE\n";
    # 1 MiB value of hex digits (no newline inside), then a last line with no newline.
    $p{c} = "SFT_V_BIG=" . join("", map { sprintf "%08x", $_ } 0 .. 131071) . "\n"
      . "SFT_LAST_NO_NL=end";
    $p{other}  = "SFT_OTHER_ONLY=x\nSFT_DUP_OTHER=other-copy\n";
    $p{hidden} = "SFT_HIDDEN_ONLY=x\nSFT_DUP_HIDDEN=hidden-copy\n";
    $p{bak}    = "SFT_BAK_ONLY=x\n";
    # Index sequence scopes (differential.sh section "index").
    $p{idx1}   = "SFT_IDX_A=idx-a-v1\nSFT_IDX_S1=s1\n";
    $p{idx1b}  = "SFT_IDX_A=idx-a-v2-changed\nSFT_IDX_S1=s1\nSFT_IDX_NEW=new\n";
    $p{idx1c}  = "SFT_IDX_A=idx-a-v2-changed\nSFT_IDX_S1=s1\nSFT_IDX_NEW=new\nSFT_IDX_B=moved-into-s1\n";
    $p{idx2}   = "SFT_IDX_B=idx-b-v1\n";
    $p{idx2b}  = "SFT_IDX_S2=s2-only\n";
    $p{idx3}   = "SFT_IDX_C=idx-c\nSFT_IDX_A=dup-in-s3\n";
    exists $p{$s} or die "unknown scope $s\n";
    print $p{$s};
  ' "$1" >"$2"
}

# fx_scope OUT SCOPE RECIPIENT...: encrypt dummy scope SCOPE to the recipients (an empty
# one is left out).
fx_scope() {
  local out="$1" scope="$2" plain list r rc
  shift 2
  plain="$(mktemp "$(dirname "$out")/.plain.XXXXXX")" || return 1
  list="$(mktemp "$(dirname "$out")/.list.XXXXXX")" || { rm -f "$plain"; return 1; }
  for r in "$@"; do [ -z "$r" ] || printf '%s\n' "$r"; done >"$list"
  fx_plain "$scope" "$plain" || { rm -f "$plain" "$list"; return 1; }
  _fx "$FX_HOME/no-key" _encrypt "$list" "$out" <"$plain"; rc=$?
  rm -f "$plain" "$list"
  return "$rc"
}

# fx_main_store DIR OURS OTHER [EXTRA]: the main matrix store at DIR/store.
#   a, c, .hidden, a.env.age.bak -> OURS only;  b -> OTHER + OURS (+ EXTRA);
#   other -> OTHER only;  readme.txt is plaintext and not a scope.
fx_main_store() {
  local d="$1/store" ours="$2" other="$3" extra="${4:-}"
  mkdir -p "$d" || return 1
  printf '1\n' >"$1/format" || return 1  # the store's format file, as init writes it (plan D9)
  fx_scope "$d/a.env.age" a "$ours" || return 1
  fx_scope "$d/b.env.age" b "$other" "$ours" "$extra" || return 1
  fx_scope "$d/c.env.age" c "$ours" || return 1
  fx_scope "$d/other.env.age" other "$other" || return 1
  fx_scope "$d/.hidden.env.age" hidden "$ours" || return 1
  fx_scope "$d/a.env.age.bak" bak "$ours" || return 1
  printf 'SFT_README_ONLY=x\n' >"$d/readme.txt"
}

# fx_sha FILE: sha256 hex of a file (sha256sum on Linux, shasum on macOS).
fx_sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum <"$1" | cut -c1-64
  else shasum -a 256 <"$1" | cut -c1-64; fi
}
