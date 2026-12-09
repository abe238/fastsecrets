#!/bin/bash
# tests/docs-check.sh [ROOT] - the docs checks (plan T11, Q17). Offline, reads only.
# tests/docs-check.sh --self-test - proves each check fails when it should, on temp copies.
#
# In README.md, llms.txt, skill/SKILL.md, AGENTS.md, CHANGELOG.md, DESIGN.md and
# docs/upgrade-from-0.x.md:
# 1. Markers. A sentence that waits for a measurement or for work not merged yet carries
#    [[MEASURE: <what> ; <evidence file or brief>]]. While libexec/fastsecrets/VERSION starts
#    with "0." the markers are listed and pass; from 1.0.0 on (a release candidate included)
#    any marker fails. A malformed one (no " ; ", no closing "]]", a "|") always fails.
# 2. T11. No 0.x variable name and no instruction to run an age program, except the hits in
#    ALLOWED below, each named by its file and a fixed text. An allowed text covers only the
#    part of the line it spans: it is taken out of the line, and any hit left still fails.
#    A file in PHASE2_FILES has its hits printed, not failed. Phase 2 rewrote those files
#    and emptied the list, so every file now fails on a hit.
# 3. Links. Every relative link, and every link into this repository on GitHub (blob/main,
#    tree/main, raw.githubusercontent.com/.../main, #anchors), must name a file in the tree,
#    and an anchor must name a heading. Targets under docs/pqc/ are merged later: listed
#    while VERSION starts with "0.", failed after. The link in the 0.x notice (src/store.rs)
#    is checked the same way.
# 4. The 0.x notice sentence (plan Q2) stands verbatim in README.md, CHANGELOG.md and the
#    upgrade page.
# bash 3.2. Needs grep, awk and sed; the self-test also needs git and tar.
# Backticks in single quotes below are Markdown, never command substitution.
# shellcheck disable=SC2016
set -uo pipefail

PHASE2_FILES=""
FILES="README.md llms.txt skill/SKILL.md AGENTS.md CHANGELOG.md DESIGN.md docs/upgrade-from-0.x.md"
Q2='1.0.0 is a fresh start: it does not read a 0.x store, and no further 0.x releases are planned.'
GH='https://github.com/abe238/fastsecrets'
RAW='https://raw.githubusercontent.com/abe238/fastsecrets/main/'

# The 0.x names. A name must not be part of a longer one (FASTSECRETS_DIR holds SECRETS_DIR).
OLD_NAMES='(^|[^A-Za-z0-9_])(SECRETS_DIR|AGE_KEY|SECRETS_STATE_DIR|SECRETS_BACKEND|SECRETS_KEYCHAIN|SECRETS_ALLOW_KEYCHAIN|SECRETS_PASTEBOARD|SECRETS_COPY_SECONDS|SECRETS_LOCK_WAIT|SECRETS_FAST_TRACE|SECRETS_FAST_FUZZ_ITERS|SECRETS_AGENT|SECRETS_FAST_AGE|_SECRETS_[A-Z_]+)([^A-Za-z0-9_]|$)|\.secrets-render\.'
# An age program to run: age with an option, age-keygen, age-plugin-se with a word or an
# option, brew install of age, "needs", "requires" or "install" (also "install X and") age,
# "run age", and age on PATH (also "age 1.3 or newer on PATH").
AGE_W='`?age`?([^A-Za-z0-9_-]|$)'
AGE_RUN='(^|[^A-Za-z0-9_./-])age --?[A-Za-z]|age-keygen|age-plugin-se +(-|[a-z])|brew install[^.;]* age([ -]|`|$)'
AGE_RUN="$AGE_RUN|(needs?|requires?) +$AGE_W|install(s|ed|ing)?([^.;]* and)? +$AGE_W"
AGE_RUN="$AGE_RUN|(^|[^A-Za-z0-9_])[Rr]un(s|ning)? +$AGE_W"
AGE_RUN="$AGE_RUN"'|(^|[^A-Za-z0-9_./-])`?age`?( [0-9.]+( or newer)?)? on (your |the )?PATH'

# The allowed hits, one per line: FILE :: a fixed text the line holds. (A plain string:
# bash 3.2 misreads a ")" in a here-document inside "$(...)".)
ALLOWED='
README.md :: age -d -i fastsecrets-pq-recovery-key.age store/all.env.age
docs/upgrade-from-0.x.md :: 0.6.0 needs `age` 1.3 or newer on PATH
docs/upgrade-from-0.x.md :: set `SECRETS_DIR` and `AGE_KEY` as you did for 0.x
docs/upgrade-from-0.x.md :: If 0.x ran with `SECRETS_BACKEND=keychain`
CHANGELOG.md :: `SECRETS_AGENT`, ...) gets past it.
CHANGELOG.md :: SECRETS_AGENT=1 fastsecrets rm OLD_TOKEN
'

self_test() {
  local me src t pass=0 fail=0
  me="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
  src="$(cd "$(dirname "$0")/.." && pwd)"
  t="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-docs-check.XXXXXX")" || { echo "docs-check: no temp folder" >&2; return 1; }
  DC_TMP="$t"
  trap 'rm -rf "$DC_TMP"' EXIT
  # The tree as it is now: tracked and new files, not ignored ones (target/ stays out).
  mkdir "$t/base"
  (cd "$src" && git ls-files --cached --others --exclude-standard | while IFS= read -r f; do [ -f "$f" ] && printf '%s\n' "$f"; done) >"$t/list"
  (cd "$src" && tar -cf - -T "$t/list") | (cd "$t/base" && tar -xf -) || { echo "docs-check: cannot copy the tree" >&2; return 1; }
  # case NAME WANT FILE TEXT [EXPECT [VERSION]]: a fresh copy, TEXT added to FILE (or VERSION
  # set, for the file VERSION), then the check, which must exit WANT (0 or 1). WANT 1 needs
  # EXPECT, a fixed text that one of the check's FAIL lines must hold. VERSION, when given,
  # is written to the copy first, so a case does not depend on the tree's own version.
  case_() {
    local name="$1" want="$2" file="$3" text="${4:-}" expect="${5:-}" version="${6:-}" rc
    rm -rf "$t/c"; cp -R "$t/base" "$t/c"
    [ -z "$version" ] || printf '%s\n' "$version" >"$t/c/libexec/fastsecrets/VERSION"
    if [ "$file" = VERSION ]; then printf '%s\n' "$text" >"$t/c/libexec/fastsecrets/VERSION"
    elif [ "$file" = Q2 ]; then sed 's/no further 0\.x releases are planned/no further 0.x release is planned/' "$t/c/README.md" >"$t/c/x" && mv "$t/c/x" "$t/c/README.md"
    elif [ -n "$file" ]; then printf '\n%s\n' "$text" >>"$t/c/$file"; fi
    "$me" "$t/c" >"$t/out" 2>&1; rc=$?
    if [ "$rc" != "$want" ]; then
      fail=$((fail+1)); echo "  FAIL [docs-check self-test] $name: exit $rc, want $want" >&2; sed 's/^/    /' "$t/out" | tail -5 >&2
    # No grep -q after a pipe here: under pipefail its early exit can kill the writer.
    elif [ "$want" = 1 ] && { [ -z "$expect" ] || ! grep 'FAIL \[docs-check\]' "$t/out" | grep -F -- "$expect" >/dev/null; }; then
      fail=$((fail+1)); echo "  FAIL [docs-check self-test] $name: no FAIL line holds: ${expect:-(no text given)}" >&2; sed 's/^/    /' "$t/out" | tail -5 >&2
    else
      pass=$((pass+1)); echo "  ok $name${expect:+: $expect}"
    fi
  }
  case_ "the tree as it is" 0 "" ""
  case_ "a marker before the release" 0 README.md '[[MEASURE: a number ; a brief]]' '' 0.6.0
  case_ "a release candidate with markers" 1 README.md '[[MEASURE: a number ; a brief]]' 'a marker in version 1.0.0-rc.1: [[MEASURE: a number ; a brief]]' 1.0.0-rc.1
  case_ "an old name" 1 README.md 'Set SECRETS_DIR first.' 'a 0.x name: Set SECRETS_DIR first.'
  case_ "a 1.0 name that holds an old one" 0 README.md 'Set FASTSECRETS_DIR first.'
  case_ "an old internal name" 1 llms.txt 'Then _SECRETS_OP is read.' 'a 0.x name: Then _SECRETS_OP is read.'
  case_ "age -d outside the allowed list" 1 llms.txt 'Run `age -d -i key.txt file.age`.' 'an age program: Run `age -d -i key.txt file.age`.'
  case_ "age-plugin-se keygen" 1 docs/upgrade-from-0.x.md 'Run age-plugin-se keygen first.' 'an age program: Run age-plugin-se keygen first.'
  case_ "brew install age" 1 CHANGELOG.md '- brew install age' 'an age program: - brew install age'
  case_ "needs age" 1 README.md 'The write side needs age.' 'an age program: The write side needs age.'
  case_ "requires age" 1 llms.txt 'The bash side requires `age` 1.3.' 'an age program: The bash side requires `age` 1.3.'
  case_ "install age" 1 README.md 'Then install age.' 'an age program: Then install age.'
  case_ "install fastsecrets and age" 1 docs/upgrade-from-0.x.md 'On the new machine, install fastsecrets and age.' 'an age program: On the new machine, install fastsecrets and age.'
  case_ "run age" 1 CHANGELOG.md 'Then run `age` by hand.' 'an age program: Then run `age` by hand.'
  case_ "age on PATH" 1 README.md 'Keep `age` on PATH.' 'an age program: Keep `age` on PATH.'
  case_ "an allowed text and a second hit on one line" 1 README.md 'age -d -i fastsecrets-pq-recovery-key.age store/all.env.age, then install age' 'an age program: age -d -i fastsecrets-pq-recovery-key.age store/all.env.age, then install age'
  case_ "an allowed text alone, on a line of its own" 0 README.md 'age -d -i fastsecrets-pq-recovery-key.age store/all.env.age'
  case_ "an old name in DESIGN.md" 1 DESIGN.md 'Set SECRETS_DIR first.' 'a 0.x name: Set SECRETS_DIR first.'
  case_ "an age program in skill/SKILL.md" 1 skill/SKILL.md 'Then install age.' 'an age program: Then install age.'
  case_ "a dead relative link" 1 README.md '[x](docs/no-such-file.md)' 'links docs/no-such-file.md, which is not in the tree'
  case_ "a dead link into this repository" 1 llms.txt '[x](https://github.com/abe238/fastsecrets/blob/main/docs/no-such-file.md)' 'links docs/no-such-file.md, which is not in the tree'
  case_ "a dead raw link" 1 README.md '<img src="https://raw.githubusercontent.com/abe238/fastsecrets/main/.github/assets/no-such.webp">' 'links .github/assets/no-such.webp, which is not in the tree'
  case_ "a dead anchor" 1 README.md '[x](#no-such-heading)' 'links README.md#no-such-heading, which is not a heading there'
  case_ "a dead README anchor from another file" 1 docs/upgrade-from-0.x.md '[x](https://github.com/abe238/fastsecrets#no-such-heading)' 'links README.md#no-such-heading, which is not a heading there'
  case_ "a docs/pqc link before the release" 0 README.md '[x](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t99/)' '' 0.6.0
  case_ "a docs/pqc link after the release" 1 README.md '[x](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/t99/)' 'links docs/pqc/evidence/t99, which is not in the tree' 1.0.0-rc.1
  case_ "a malformed marker" 1 README.md '[[MEASURE: no evidence named]]' 'a malformed marker: [[MEASURE: no evidence named]]'
  case_ "a marker with a bar" 1 README.md '[[MEASURE: a | b ; brief]]' 'a malformed marker: [[MEASURE: a | b ; brief]]'
  case_ "the Q2 sentence changed" 1 Q2 "" 'README.md does not hold the 0.x notice sentence (Q2) verbatim'
  echo "docs-check self-test: $pass passed, $fail failed"
  [ "$fail" = 0 ]
}
if [ "${1:-}" = --self-test ]; then self_test; exit $?; fi

[ $# -le 1 ] || { echo "usage: $0 [ROOT] | --self-test" >&2; exit 2; }
ROOT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
ROOT="$(cd "$ROOT" && pwd)" || { echo "docs-check: no folder $1" >&2; exit 2; }
FAIL=0
bad() { FAIL=$((FAIL+1)); echo "  FAIL [docs-check] $*" >&2; }
in_list() { case " $2 " in *" $1 "*) return 0 ;; esac; return 1; }

VERSION="$(head -1 "$ROOT/libexec/fastsecrets/VERSION" 2>/dev/null)" || VERSION=""
[ -n "$VERSION" ] || { echo "docs-check: no libexec/fastsecrets/VERSION" >&2; exit 1; }
case "$VERSION" in 0.*) release=0 ;; *) release=1 ;; esac

for f in $FILES; do [ -f "$ROOT/$f" ] || bad "$f is missing"; done

# ---- 1. markers ---------------------------------------------------------------------------
n_mark=0
for f in $FILES; do
  [ -f "$ROOT/$f" ] || continue
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    ln="${hit%%:*}"; m="${hit#*:}"
    n_mark=$((n_mark+1))
    if ! printf '%s\n' "$m" | grep -q -E '^\[\[MEASURE: [^];|]+ ; [^];|]+\]\]$'; then
      bad "$f:$ln: a malformed marker: $m"
    elif [ "$release" = 1 ]; then
      bad "$f:$ln: a marker in version $VERSION: $m"
    else
      echo "MEASURE $f:$ln: $m"
    fi
  done < <(grep -n -o -E '\[\[MEASURE:[^]]*(\]\])?' "$ROOT/$f" || true)
done

# ---- 2. T11: old names and age programs ---------------------------------------------------
unallowed() { # FILE LINE: LINE with every allowed text for FILE taken out
  local file="$1" line="$2" e at
  while IFS= read -r e; do
    [ "${e%% :: *}" = "$file" ] || continue
    at="${e#* :: }"
    line="${line//"$at"/ }"
  done <<<"$ALLOWED"
  printf '%s\n' "$line"
}
for f in $FILES; do
  [ -f "$ROOT/$f" ] || continue
  for kind in name age; do
    if [ "$kind" = name ]; then re="$OLD_NAMES"; what="a 0.x name"; else re="$AGE_RUN"; what="an age program"; fi
    while IFS= read -r hit; do
      [ -n "$hit" ] || continue
      ln="${hit%%:*}"; line="${hit#*:}"
      unallowed "$f" "$line" | grep -q -E "$re" || continue
      if in_list "$f" "$PHASE2_FILES"; then echo "PHASE2 $f:$ln: $what: $line"
      else bad "$f:$ln: $what: $line"; fi
    done < <(grep -n -E "$re" "$ROOT/$f" || true)
  done
done

# ---- 3. links -----------------------------------------------------------------------------
# slugs FILE: GitHub's anchors for the headings of FILE (code fences left out).
slugs() {
  awk '/^ *```/ { f = !f; next }
       !f && /^##?#?#?#?#? / { h = $0; sub(/^#+ +/, "", h); h = tolower(h); gsub(/[^a-z0-9 _-]/, "", h); gsub(/ /, "-", h); print h }' "$1"
}
n_pending=0
# check FROM LINE PATH ANCHOR: PATH is relative to ROOT ("" for FROM itself).
check() {
  local from="$1" ln="$2" p="$3" a="$4" target
  if [ -z "$p" ]; then target="$from"; else target="$p"; fi
  target="${target%/}"
  if [ ! -e "$ROOT/$target" ]; then
    case "$target" in
      docs/pqc|docs/pqc/*)
        n_pending=$((n_pending+1))
        if [ "$release" = 1 ]; then bad "$from:$ln: links $target, which is not in the tree"
        else echo "PENDING $from:$ln: $target (docs/pqc is merged later)"; fi ;;
      *) bad "$from:$ln: links $target, which is not in the tree" ;;
    esac
    return
  fi
  if [ -n "$a" ]; then
    case "$target" in
      *.md) slugs "$ROOT/$target" | grep -x -F -- "$a" >/dev/null || bad "$from:$ln: links $target#$a, which is not a heading there" ;;
    esac
  fi
}
for f in $FILES; do
  [ -f "$ROOT/$f" ] || continue
  dir="$(dirname "$f")"
  while IFS= read -r hit; do
    [ -n "$hit" ] || continue
    ln="${hit%%:*}"; l="${hit#*:}"
    case "$l" in
      ']('*) l="${l#](}"; l="${l%)}" ;;
      *) l="${l#*=\"}"; l="${l%\"}" ;;
    esac
    l="${l%% *}"
    a=""; case "$l" in *'#'*) a="${l#*#}"; l="${l%%#*}" ;; esac
    case "$l" in
      "$GH"/blob/main/*|"$GH"/tree/main/*) p="${l#"$GH"/*/main/}"; check "$f" "$ln" "$p" "$a" ;;
      "$RAW"*) check "$f" "$ln" "${l#"$RAW"}" "$a" ;;
      "$GH") check "$f" "$ln" README.md "$a" ;;
      http://*|https://*|mailto:*) ;;
      "") check "$f" "$ln" "" "$a" ;;
      *) if [ "$dir" = . ]; then p="$l"; else p="$dir/$l"; fi
         check "$f" "$ln" "$p" "$a" ;;
    esac
  done < <(grep -n -o -E '\]\([^) ]+\)|(href|src|srcset)="[^"]+"' "$ROOT/$f" || true)
done
# The 0.x notice's link (src/store.rs).
nl="$(grep -o -E "$GH/blob/main/[^ \"]+" "$ROOT/src/store.rs" 2>/dev/null | head -1)"
if [ -n "$nl" ]; then check src/store.rs notice "${nl#"$GH"/blob/main/}" ""
else bad "src/store.rs: no link in the 0.x notice"; fi

# ---- 4. the Q2 sentence -------------------------------------------------------------------
for f in README.md CHANGELOG.md docs/upgrade-from-0.x.md; do
  [ -f "$ROOT/$f" ] || continue
  tr '\n' ' ' <"$ROOT/$f" | sed -E 's/  +/ /g; s/> //g' | grep -q -F -- "$Q2" || bad "$f does not hold the 0.x notice sentence (Q2) verbatim"
done

echo "docs-check: version $VERSION; $n_mark markers; $n_pending links pending (docs/pqc); $FAIL failed"
[ "$FAIL" = 0 ]
