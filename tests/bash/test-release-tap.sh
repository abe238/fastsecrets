#!/bin/bash
# The `tap` job of .github/workflows/release.yml, run here. A workflow cannot run here, so
# the test reads the job's steps out of the file as it is (never a copy) and runs each
# `run:` step whose `if:` holds, in order, the way GitHub runs a step with no `shell:`
# (`bash -e FILE`), stopping at the first step that fails. `gh` and `base64` are stand-ins
# on PATH in every case: the job runs on Ubuntu with GNU `base64 -w0`, which macOS's base64
# does not take. The stand-ins record their arguments, answer what the case sets, and
# reach no network; the steps get a cleared environment with dummy token names. Anything
# in the job this test does not know fails the test, so a change to the job cannot pass by
# being skipped here. At the job level: a key other than needs, if, runs-on, permissions,
# env and steps (each once), any other line before the first step, permissions that lack
# contents: read or hold a write, and an env other than the one line
# `HAVE_TAP_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN != '' }}` (the cases set it to "true" or
# "false"; without it the test stops before the cases, which never stand in for it). Of
# needs, if and runs-on only the names are checked, not their values. In a step: a key
# other than name, if, env and run (so `uses:` and `continue-on-error:` fail), an `if:` or
# an env entry it does not know, and `${{` in a script. Beyond the tap job: `secrets.` or
# `id-token` on a line that is not a comment, outside any job (the workflow's top level,
# which reaches every job) or anywhere in the dry-run job, fails the test, and so does a
# workflow with no dry-run job.
#   RELEASE_YML=FILE      run it on another copy of the workflow (an older commit's, to compare)
#   RELEASE_TAP_LOG=DIR   keep each case's records and the extracted steps there
. "$(dirname "$0")/lib.sh"

WF="${RELEASE_YML:-$TESTS/../../.github/workflows/release.yml}"
REPO_NAME=example-owner/fastsecrets
TAG=v1.0.0
NOT_FOUND='{"message":"Not Found","documentation_url":"https://docs.github.com/rest","status":"404"}'
# The stand-in formula and its base64, worked out apart from the stand-in.
B64=Y2xhc3MgRmFzdHNlY3JldHMgPCBGb3JtdWxhCiAgZGVzYyAic3RhbmQtaW4gZm9ybXVsYSBmb3IgYSB0ZXN0IgplbmQK

# ---- the job's steps, one set of files per step: N.name N.if N.env N.run N.uses N.other ----
SD="$T/steps"; mkdir -p "$SD"
[ -f "$WF" ] || { fail "no workflow at $WF"; finish; exit 1; }
# The workflow's top level (env:, defaults:, permissions:) reaches every job, and the
# dry-run job runs the build code of every dependency: neither may name a secret or
# id-token, and the dry-run job must be there.
while IFS= read -r line; do fail "$line"; done < <(awk '
  /^jobs:/ { injobs = 1; next }
  /^[^ #]/ { injobs = 0 }
  injobs && /^  [^ #]/ { job = $0; sub(/^  /, "", job); sub(/:.*/, "", job); if (job == "dry-run") seen = 1 }
  /^[ ]*#/ { next }
  (!injobs || job == "dry-run") && (/secrets\./ || /id-token/) {
    print "line " NR ", " (injobs ? "in the dry-run job" : "outside any job") ", names a secret or id-token: " $0
  }
  END { if (!seen) print "the workflow has no dry-run job" }
' "$WF")
awk -v dir="$SD" '
  function out(ext, s) { print s > (dir "/" n "." ext) }
  function key(s,   k, v) {
    k = s; sub(/:.*/, "", k)
    v = s; sub(/^[^:]*:[ ]*/, "", v)
    if (k == "run" && v ~ /^\|[ ]*$/) { inrun = 1; ind = -1; return }
    if (k == "env" && v == "") { inenv = 1; return }
    out(k, v)
  }
  /^  tap:[ ]*$/ { job = 1; next }
  job && /^  [^ #]/ { job = 0 }
  !job { next }
  inrun {
    if ($0 ~ /^[ ]*$/) { out("run", ""); next }
    match($0, /^ */)
    if (ind < 0) ind = RLENGTH
    if (RLENGTH >= ind && ind > 8) { out("run", substr($0, ind + 1)); next }
    inrun = 0
  }
  inenv {
    if ($0 ~ /^          [A-Za-z_][A-Za-z0-9_]*:/) { s = $0; sub(/^ +/, "", s); out("env", s); next }
    inenv = 0
  }
  perm {
    if ($0 ~ /^      [^ ]/) { s = $0; sub(/^ +/, "", s); sub(/[ ]+#.*$/, "", s); print s > (dir "/permissions"); next }
    perm = 0
  }
  jenv {
    if ($0 ~ /^      [^ ]/) { s = $0; sub(/^ +/, "", s); print s > (dir "/jobenv"); next }
    jenv = 0
  }
  /^[ ]*#/ || /^[ ]*$/ { next }
  /^    [^ ]/ {
    s = $0; sub(/^ +/, "", s); k = s; sub(/:.*/, "", k); v = s; sub(/^[^:]*:[ ]*/, "", v)
    print k > (dir "/jobkeys")
    if (k == "permissions" && v == "") perm = 1
    if (k == "env" && v == "") jenv = 1
    next
  }
  /^      - / { n++; s = $0; sub(/^      - /, "", s); key(s); next }
  n > 0 && /^        [A-Za-z_-]+:/ { s = $0; sub(/^        /, "", s); key(s); next }
  n > 0 { out("other", $0) }
  { print > (dir "/jobother") }
  END { print n > (dir "/count") }
' "$WF"
NSTEPS="$(cat "$SD/count" 2>/dev/null)"
case "$NSTEPS" in [3-9]) pass ;; *) fail "the tap job's steps were not found in $WF (got '${NSTEPS:-nothing}')"; finish; exit 1 ;; esac
# The job's token reads the latest release: in a private repository that needs contents: read.
has "the tap job's permissions hold contents: read" "$(cat "$SD/permissions" 2>/dev/null)" "contents: read"
hasnt "and nothing that writes" "$(cat "$SD/permissions" 2>/dev/null)" "write"
# The job's own keys, wherever they stand in the job: these six, each once, and no other
# line before the first step.
JOB_KEYS="needs if runs-on permissions env steps"
for k in $JOB_KEYS; do
  c="$(grep -c -x -F -e "$k" "$SD/jobkeys" 2>/dev/null)"
  case "${c:-0}" in
    1) ;;
    0) fail "the tap job has no '$k:' key" ;;
    *) fail "the tap job has '$k:' $c times" ;;
  esac
done
while IFS= read -r k; do
  case " $JOB_KEYS " in *" $k "*) ;; *) fail "the tap job has a key this test does not know: '$k:'" ;; esac
done < <(cat "$SD/jobkeys" 2>/dev/null)
[ -f "$SD/jobother" ] && fail "the tap job has a line this test does not know: $(head -1 "$SD/jobother")"
i=0
while [ "$i" -lt "$NSTEPS" ]; do
  i=$((i+1))
  for f in "$SD/$i".*; do
    [ -e "$f" ] || continue
    case "${f##*/"$i".}" in
      name|if|env|run) ;;
      other) fail "step $i has a line this test does not know: $(head -1 "$f")" ;;
      uses) fail "step $i is a uses: step, which this test cannot run" ;;
      *) fail "step $i has a key this test does not know: '${f##*/"$i".}:'" ;;
    esac
  done
  [ -f "$SD/$i.run" ] || fail "step $i has no run:"
  # shellcheck disable=SC2016  # the literal text ${{, not an expansion
  grep -q -F '${{' "$SD/$i.run" 2>/dev/null && fail "step $i's script holds \${{, which GitHub fills in and this test does not"
done
if [ -n "${RELEASE_TAP_LOG:-}" ]; then mkdir -p "$RELEASE_TAP_LOG/steps" && cp "$SD"/* "$RELEASE_TAP_LOG/steps/"; fi
# The job's env: exactly the one line whose value the cases set, "true" or "false". Without
# it, on GitHub every step that writes would skip; the cases never stand in for it.
TOKEN_LINE="HAVE_TAP_TOKEN: \${{ secrets.HOMEBREW_TAP_TOKEN != '' }}"
c="$(grep -c -x -F -e "$TOKEN_LINE" "$SD/jobenv" 2>/dev/null)"
case "${c:-0}" in
  1) ;;
  0) fail "the tap job's env has no line '$TOKEN_LINE': the cases are not run"; finish; exit 1 ;;
  *) fail "the tap job's env has '$TOKEN_LINE' $c times" ;;
esac
while IFS= read -r line; do
  [ "$line" = "$TOKEN_LINE" ] || fail "the tap job's env has an entry this test does not know: $line"
done < <(cat "$SD/jobenv" 2>/dev/null)

# ---- the stand-ins ---------------------------------------------------------------------
STUBS="$T/stubs"; mkdir -p "$STUBS"
cat >"$STUBS/gh" <<'EOF'
#!/bin/bash
# Stand-in for gh: records each call (GH_TOKEN's dummy name and the arguments, one per
# line in gh.N) and answers as the case says. Any other call is unexpected.
k=1; [ -f "$STUB_REC/gh.calls" ] && k=$(( $(wc -l <"$STUB_REC/gh.calls") + 1 ))
printf '%s\n' "$@" >"$STUB_REC/gh.$k"
printf '%s %s\n' "${GH_TOKEN:-no-token}" "$*" >>"$STUB_REC/gh.calls"
unexpected() { echo "STUB-UNEXPECTED-CALL gh $*" >&2; echo "gh $*" >>"$STUB_REC/unexpected"; exit 99; }
# What gh does on an error (cli/cli pkg/cmd/api/api.go, processResponse): the error body
# goes to standard output, --jq is not applied, one line to standard error, exit 1.
not_found() { printf '%s\n' "$STUB_NOT_FOUND"; echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
case "$1 ${2:-}" in
  "release download")
    dir=""; prev=""
    for a in "$@"; do [ "$prev" = --dir ] && dir="$a"; prev="$a"; done
    [ -n "$dir" ] || unexpected "$@"
    mkdir -p "$dir"
    case "$STUB_FORMULA" in
      good) printf 'class Fastsecrets < Formula\n  desc "stand-in formula for a test"\nend\n' >"$dir/fastsecrets.rb" ;;
      empty) : >"$dir/fastsecrets.rb" ;;
      none) ;;
    esac
    exit 0 ;;
esac
case "$*" in
  "api repos/$STUB_REPO/releases/latest --jq .tag_name")
    [ "$STUB_LATEST" = FAIL ] && not_found
    printf '%s\n' "$STUB_LATEST"; exit 0 ;;
  "api repos/"*"/homebrew-tap/contents/Formula/fastsecrets.rb --jq .sha")
    [ "$STUB_TAP_FILE" = missing ] && not_found
    echo stand-in-blob-sha; exit 0 ;;
  "api -X PUT repos/"*"/homebrew-tap/contents/Formula/fastsecrets.rb "*)
    echo stand-in-commit-sha; exit 0 ;;
esac
unexpected "$@"
EOF
cat >"$STUBS/base64" <<'EOF'
#!/bin/bash
# Stand-in for GNU `base64 -w0 FILE`: records its arguments; fails as the case says, after
# writing part of an answer, so a script that uses output of a failed run shows it.
printf '%s\n' "$*" >>"$STUB_REC/base64.calls"
[ "$#" = 2 ] && [ "$1" = -w0 ] || { echo "STUB-UNEXPECTED-CALL base64 $*" >&2; echo "base64 $*" >>"$STUB_REC/unexpected"; exit 99; }
if [ "$STUB_BASE64" = fail ]; then printf 'UEFSVElB'; echo "base64: write error" >&2; exit 1; fi
[ -f "$2" ] || { echo "base64: $2: No such file or directory" >&2; exit 1; }
exec /usr/bin/perl -MMIME::Base64 -0777 -ne 'print encode_base64($_, "")' "$2"
EOF
chmod +x "$STUBS/gh" "$STUBS/base64"

# run_job CASE HAVE_TOKEN LATEST TAP_FILE FORMULA BASE64: the job's steps as GitHub runs
# them. Sets RC (0 when every step that ran passed), FAILED (the failing step's name), OUT
# (everything the steps printed), and W (the case folder: rec/ holds the records).
run_job() {
  local name="$1" have="$2" latest="$3" tapfile="$4" formula="$5" b64="$6" j cond line tok
  local extra
  W="$T/case/$name"; mkdir -p "$W/temp" "$W/rec" "$W/gh-config"
  RC=0; FAILED=""; : >"$W/out"
  j=0
  while [ "$j" -lt "$NSTEPS" ]; do
    j=$((j+1))
    cond="$(cat "$SD/$j.if" 2>/dev/null)"
    case "$cond" in
      "env.HAVE_TAP_TOKEN == 'true'") [ "$have" = true ] || continue ;;
      "env.HAVE_TAP_TOKEN != 'true'") [ "$have" != true ] || continue ;;
      *) fail "$name: step $j has an if: this test does not know: '$cond'"; RC=97; FAILED="?"; break ;;
    esac
    tok=""
    if [ -f "$SD/$j.env" ]; then
      while IFS= read -r line; do
        # shellcheck disable=SC2016  # the workflow's literal ${{ ... }} text
        case "$line" in
          'GH_TOKEN: ${{ github.token }}') tok=stand-in-job-token ;;
          'GH_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}') tok=stand-in-tap-token ;;
          *) fail "$name: step $j has an env entry this test does not know: $line"; RC=97 ;;
        esac
      done <"$SD/$j.env"
      [ "$RC" = 0 ] || { FAILED="?"; break; }
    fi
    extra=(); [ -n "$tok" ] && extra=(GH_TOKEN="$tok")
    (cd "$W" && env -i PATH="$STUBS:/usr/bin:/bin" HOME="$HOME" LANG=C \
        GITHUB_REF_NAME="$TAG" GITHUB_REPOSITORY="$REPO_NAME" RUNNER_TEMP="$W/temp" HAVE_TAP_TOKEN="$have" \
        GH_CONFIG_DIR="$W/gh-config" HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 \
        STUB_REC="$W/rec" STUB_REPO="$REPO_NAME" STUB_NOT_FOUND="$NOT_FOUND" STUB_LATEST="$latest" \
        STUB_TAP_FILE="$tapfile" STUB_FORMULA="$formula" STUB_BASE64="$b64" ${extra[@]+"${extra[@]}"} \
        /bin/bash -e "$SD/$j.run") >>"$W/out" 2>&1 || { RC=$?; FAILED="$(cat "$SD/$j.name" 2>/dev/null)"; break; }
  done
  OUT="$(cat "$W/out")"
  if [ -n "${RELEASE_TAP_LOG:-}" ]; then mkdir -p "$RELEASE_TAP_LOG/$name" && cp -R "$W/rec" "$W/out" "$RELEASE_TAP_LOG/$name/"; fi
}
# The record of the PUT call, if one was made.
put_record() {
  local f
  for f in "$W"/rec/gh.[0-9]*; do
    if [ "$(sed -n 2,3p "$f" 2>/dev/null | tr '\n' ' ')" = "-X PUT " ]; then echo "$f"; fi
  done
}
calls() { cat "$W/rec/gh.calls" 2>/dev/null; }
no_unexpected() { no "$1: no call the stand-ins do not know" test -s "$W/rec/unexpected"; }
# What a step that stops before the write must leave: a failure in the named step, with
# its reason, the download done before it, and no PUT.
stopped() {
  local c="$1" step="$2" why="$3"
  if [ "$RC" != 0 ]; then pass; else fail "$c: the job should fail, it passed"; fi
  eq "$c: the step that stops it" "$FAILED" "$step"
  has "$c: says why" "$OUT" "$why"
  has "$c: the download before it ran" "$(calls)" "stand-in-job-token release download $TAG --repo $REPO_NAME --pattern fastsecrets.rb"
  eq "$c: no PUT" "$(put_record)" ""
  no_unexpected "$c"
}
# The PUT as the tap job made it before the change, minus its path (line 4, checked apart).
want_put() {
  printf '%s\n' api -X PUT -f "message=fastsecrets ${TAG#v}" -f "content=$B64"
  [ "$1" = with-sha ] && printf '%s\n' -f sha=stand-in-blob-sha
  printf '%s\n' --jq .commit.sha
}
check_put() {
  local c="$1" r; r="$(put_record)"
  if [ -n "$r" ] && [ "$(printf '%s\n' "$r" | wc -l | tr -d ' ')" = 1 ]; then pass; else fail "$c: wanted one PUT, got: '$r'"; return; fi
  eq "$c: the PUT's arguments" "$(sed 4d "$r")" "$(want_put "$2")"
  case "$(sed -n 4p "$r")" in
    repos/*/homebrew-tap/contents/Formula/fastsecrets.rb) pass ;;
    *) fail "$c: the PUT's path is '$(sed -n 4p "$r")'" ;;
  esac
  has "$c: the PUT used the tap token" "$(calls)" "stand-in-tap-token api -X PUT"
}
LATEST_CALL="stand-in-job-token api repos/$REPO_NAME/releases/latest --jq .tag_name"

# ---- the cases ---------------------------------------------------------------------------
c="same-as-before"
run_job "$c" true "$TAG" present good ok
eq "$c: the job passes" "$RC:$FAILED" "0:"
check_put "$c" with-sha
has "$c: the latest release was read, with the job's token" "$(calls)" "$LATEST_CALL"
eq "$c: base64 read the downloaded formula" "$(cat "$W/rec/base64.calls" 2>/dev/null)" "-w0 $W/temp/formula/fastsecrets.rb"
no_unexpected "$c"

# Not the latest release (a plain tag on an older line, made with --latest=false, or a
# re-run of an old run's tap job after a newer release): the job writes nothing and ends
# with a warning and exit 0. Before W8 it failed in the check step.
c="another-tag-is-latest"
run_job "$c" true v1.0.1 present good ok
eq "$c: the job passes" "$RC:$FAILED" "0:"
has "$c: the check says which tag is the latest" "$OUT" "the latest release is 'v1.0.1', not $TAG"
case "$(printf '%s\n' "$OUT" | tail -1)" in
  "::warning::$TAG is not the latest release (that is 'v1.0.1'): the tap is not written"*) pass ;;
  *) fail "$c: wanted the job to end with a ::warning:: line; got: $(printf '%s\n' "$OUT" | tail -1)" ;;
esac
has "$c: the latest release was read, with the job's token" "$(calls)" "$LATEST_CALL"
eq "$c: no PUT" "$(put_record)" ""
hasnt "$c: no call with the tap token" "$(calls)" "stand-in-tap-token"
eq "$c: base64 never ran" "$(cat "$W/rec/base64.calls" 2>/dev/null)" ""
no_unexpected "$c"

c="latest-lookup-fails"
run_job "$c" true FAIL present good ok
stopped "$c" "This tag is still the latest release" "cannot read the latest release of $REPO_NAME"

c="formula-not-on-the-tap"
run_job "$c" true "$TAG" missing good ok
eq "$c: the job passes" "$RC:$FAILED" "0:"
check_put "$c" no-sha
hasnt "$c: the error body is not sent as a sha" "$(cat "$W"/rec/gh.[0-9]* 2>/dev/null)" "sha={"
no_unexpected "$c"

c="base64-fails"
run_job "$c" true "$TAG" present good fail
stopped "$c" "Update the Homebrew tap (through the contents API, no git identity needed)" "base64 failed"

c="formula-empty"
run_job "$c" true "$TAG" present empty ok
stopped "$c" "Update the Homebrew tap (through the contents API, no git identity needed)" "no formula at"

c="formula-missing"
run_job "$c" true "$TAG" present none ok
stopped "$c" "Update the Homebrew tap (through the contents API, no git identity needed)" "no formula at"

# No tap token: the latest release is read with the job's token (before W8 there was no gh
# call at all), and the warning says whether a hand push is right.
c="no-tap-token"
run_job "$c" false "$TAG" present good ok
eq "$c: the job passes" "$RC:$FAILED" "0:"
case "$(printf '%s\n' "$OUT" | head -1)" in
  "::warning::HOMEBREW_TAP_TOKEN is not set; the tap is skipped and the owner pushes fastsecrets.rb by hand") pass ;;
  *) fail "$c: wanted a ::warning:: line, which shows in the run summary; got: $(printf '%s\n' "$OUT" | head -1)" ;;
esac
eq "$c: one gh call, the latest release, with the job's token" "$(calls)" "$LATEST_CALL"
no_unexpected "$c"

c="no-tap-token-older-line"
run_job "$c" false v1.0.1 present good ok
eq "$c: the job passes" "$RC:$FAILED" "0:"
case "$(printf '%s\n' "$OUT" | head -1)" in
  "::warning::HOMEBREW_TAP_TOKEN is not set, and $TAG is not the latest release (that is 'v1.0.1'): do not push this release's fastsecrets.rb to the tap"*) pass ;;
  *) fail "$c: wanted a ::warning:: line that says not to push; got: $(printf '%s\n' "$OUT" | head -1)" ;;
esac
hasnt "$c: never says to push by hand" "$OUT" "by hand"
eq "$c: one gh call, the latest release, with the job's token" "$(calls)" "$LATEST_CALL"
eq "$c: no PUT" "$(put_record)" ""
no_unexpected "$c"

c="no-tap-token-lookup-fails"
run_job "$c" false FAIL present good ok
if [ "$RC" != 0 ]; then pass; else fail "$c: the job should fail, it passed"; fi
eq "$c: the step that stops it" "$FAILED" "No tap token"
has "$c: says not to push" "$OUT" "do not push this release's fastsecrets.rb to the tap until releases/latest names $TAG"
hasnt "$c: never says to push by hand" "$OUT" "by hand"
eq "$c: no PUT" "$(put_record)" ""
no_unexpected "$c"

# This tag is not the latest release, and the latest is NOT a higher version: the newest
# release lacks its latest mark (W8 fix round, finding 1). The job fails red, with or
# without the token, and writes nothing.
for latest in v0.9.0 v1.0.0-rc.1 not-a-version; do
  c="latest-not-higher-$latest"
  run_job "$c" true "$latest" present good ok
  if [ "$RC" != 0 ]; then pass; else fail "$c: the job should fail, it passed"; fi
  eq "$c: the step that stops it" "$FAILED" "This tag is still the latest release"
  has "$c: says why" "$OUT" "::error::$TAG is not the latest release, but the latest ('$latest') is not a higher version"
  eq "$c: no PUT" "$(put_record)" ""
  hasnt "$c: no call with the tap token" "$(calls)" "stand-in-tap-token"
  eq "$c: base64 never ran" "$(cat "$W/rec/base64.calls" 2>/dev/null)" ""
  no_unexpected "$c"
  c="no-tap-token-latest-not-higher-$latest"
  run_job "$c" false "$latest" present good ok
  if [ "$RC" != 0 ]; then pass; else fail "$c: the job should fail, it passed"; fi
  eq "$c: the step that stops it" "$FAILED" "No tap token"
  has "$c: says why" "$OUT" "::error::HOMEBREW_TAP_TOKEN is not set, and $TAG is not the latest release, but the latest ('$latest') is not a higher version"
  hasnt "$c: never says to push by hand" "$OUT" "by hand"
  eq "$c: one gh call, the latest release, with the job's token" "$(calls)" "$LATEST_CALL"
  no_unexpected "$c"
done
# Numbers compare as numbers: with TAG v1.0.0, a latest of v1.0.10 is higher (a warning,
# the job passes) and v0.10.0 is lower (the job fails).
c="numbers-not-text-higher"
run_job "$c" true v1.0.10 present good ok
eq "$c: the job passes" "$RC:$FAILED" "0:"
eq "$c: no PUT" "$(put_record)" ""
c="numbers-not-text-lower"
run_job "$c" true v0.10.0 present good ok
eq "$c: the step that stops it" "$FAILED" "This tag is still the latest release"

# The write step alone, as if the check before it were gone or moved after it: it must not
# write without the check's record of the latest release.
c="write-without-the-check"
W="$T/case/$c"; mkdir -p "$W/temp/formula" "$W/rec" "$W/gh-config"
printf 'class Fastsecrets < Formula\nend\n' >"$W/temp/formula/fastsecrets.rb"
WSTEP=""
i=0
while [ "$i" -lt "$NSTEPS" ]; do i=$((i+1)); [ "$(cat "$SD/$i.name" 2>/dev/null)" = "Update the Homebrew tap (through the contents API, no git identity needed)" ] && WSTEP="$i"; done
if [ -z "$WSTEP" ]; then fail "$c: no write step found"; else
  RC=0
  (cd "$W" && env -i PATH="$STUBS:/usr/bin:/bin" HOME="$HOME" LANG=C GITHUB_REF_NAME="$TAG" GITHUB_REPOSITORY="$REPO_NAME" \
      RUNNER_TEMP="$W/temp" HAVE_TAP_TOKEN=true GH_CONFIG_DIR="$W/gh-config" HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 \
      STUB_REC="$W/rec" STUB_REPO="$REPO_NAME" STUB_NOT_FOUND="$NOT_FOUND" STUB_LATEST="$TAG" STUB_TAP_FILE=present \
      STUB_FORMULA=good STUB_BASE64=ok GH_TOKEN=stand-in-tap-token /bin/bash -e "$SD/$WSTEP.run") >"$W/out" 2>&1 || RC=$?
  if [ "$RC" != 0 ]; then pass; else fail "$c: the write step passed with no record of the latest release"; fi
  has "$c: says why" "$(cat "$W/out")" "the latest release was not read before this step"
  eq "$c: no gh call" "$(calls)" ""
fi
finish
