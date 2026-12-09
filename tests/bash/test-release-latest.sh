#!/bin/bash
# The "GitHub Release" step of the release job in .github/workflows/release.yml, run here:
# which of --latest, --latest=false or --prerelease --latest=false `gh release create` gets,
# and the read-back of releases/latest after it. A workflow cannot run here, so the test
# reads the step out of the file as it is (never a copy) and runs its script the way GitHub
# runs a step with no `shell:` (`bash -e FILE`), with a cleared environment. `gh` and `sleep`
# are stand-ins on PATH: gh answers the release list from JSON pages (filtered with the real
# jq, as gh's --jq does), records `gh release create` (and fails it when the case says so),
# and answers releases/latest as the case says (a read the case names fails); sleep records
# and returns at once. The step's awk is this machine's (on CI's ubuntu-24.04 leg, the
# runner's): the test prints which one ran. Also checked: the step has only the keys name,
# env and run; its env is exactly GH_TOKEN and CANDIDATE as below (the cases set CANDIDATE
# as GitHub would from the tag); no `${{` in its script; the release job has only the keys
# needs, if, runs-on, concurrency, permissions and steps, with needs and if exactly as
# below; its concurrency is group release-latest, cancel-in-progress false, queue max; and
# the file has no `defaults:` key anywhere (one can give the step another shell).
#   RELEASE_YML=FILE   run it on another copy of the workflow (an older commit's, to compare)
. "$(dirname "$0")/lib.sh"

WF="${RELEASE_YML:-$TESTS/../../.github/workflows/release.yml}"
REPO_NAME=example-owner/fastsecrets
[ -f "$WF" ] || { fail "no workflow at $WF"; finish; exit 1; }
JQ="$(command -v jq)" || { fail "jq is not on this machine: the stand-in gh needs it"; finish; exit 1; }

# ---- the step, as GitHub gets it: $SD/keys, $SD/env, $SD/run, $SD/other, $SD/found ----------
SD="$T/step"; mkdir -p "$SD"
awk -v dir="$SD" '
  /^  release:[ ]*$/ { job = 1; next }
  job && /^  [^ #]/ { job = 0 }
  !job { next }
  /^    [A-Za-z_-]+:/ {
    k = $0; sub(/^ +/, "", k); v = k; sub(/:.*/, "", k); print k > (dir "/jobkeys")
    if (k == "needs" || k == "if") print v > (dir "/jobhead")
  }
  /^    concurrency:[ ]*$/ { conc = 1; next }
  conc {
    if ($0 ~ /^      [^ ]/) { s = $0; sub(/^ +/, "", s); print s > (dir "/concurrency"); next }
    conc = 0
  }
  /^      - / { step = ($0 ~ /^      - name: GitHub Release[ ]*$/); if (step) found++; inrun = 0; inenv = 0; next }
  !step { next }
  inrun {
    if ($0 ~ /^[ ]*$/) { print "" > (dir "/run"); next }
    if ($0 ~ /^          /) { print substr($0, 11) > (dir "/run"); next }
    inrun = 0
  }
  inenv {
    if ($0 ~ /^          [A-Za-z_][A-Za-z0-9_]*:/) { s = $0; sub(/^ +/, "", s); print s > (dir "/env"); next }
    inenv = 0
  }
  /^[ ]*#/ || /^[ ]*$/ { next }
  /^        run: \|[ ]*$/ { inrun = 1; print "run" > (dir "/keys"); next }
  /^        env:[ ]*$/ { inenv = 1; print "env" > (dir "/keys"); next }
  /^        [A-Za-z_-]+:/ { s = $0; sub(/^ +/, "", s); sub(/:.*/, "", s); print s > (dir "/keys"); next }
  { print > (dir "/other") }
  END { print found + 0 > (dir "/found") }
' "$WF"
eq "one GitHub Release step in the release job" "$(cat "$SD/found" 2>/dev/null)" 1
[ -s "$SD/run" ] || { fail "the GitHub Release step has no run: | block in $WF"; finish; exit 1; }
eq "the step's keys (after its name): env and run" "$(tr '\n' ' ' <"$SD/keys" 2>/dev/null)" "env run "
[ -f "$SD/other" ] && fail "the step has a line this test does not know: $(head -1 "$SD/other")"
# A quoted here-document: macOS /bin/bash 3.2 garbles "\${{ ... '-' }}" inside $(...).
cat >"$SD/want-env" <<'EOF'
GH_TOKEN: ${{ github.token }}
CANDIDATE: ${{ contains(github.ref_name, '-') }}
EOF
eq "the step's env" "$(cat "$SD/env" 2>/dev/null)" "$(cat "$SD/want-env")"
# shellcheck disable=SC2016
grep -q -F '${{' "$SD/run" && fail "the step's script holds \${{, which GitHub fills in and this test does not"
grep -q 'gh release create' "$SD/run" || fail "the step does not run gh release create"
eq "the release job's concurrency" "$(cat "$SD/concurrency" 2>/dev/null)" "$(printf '%s\n' 'group: release-latest' 'cancel-in-progress: false' 'queue: max')"
# The job's own keys: a continue-on-error, a timeout or another needs/if would change when
# the job runs or what its failure does, which no case here would see.
eq "the release job's keys" "$(tr '\n' ' ' <"$SD/jobkeys" 2>/dev/null)" "needs if runs-on concurrency permissions steps "
cat >"$SD/want-jobhead" <<'EOF'
needs: [build, dry-run, preflight]
if: ${{ !cancelled() && needs.build.result == 'success' && (needs.preflight.result == 'success' || (needs.preflight.result == 'skipped' && contains(github.ref_name, '-'))) }}
EOF
eq "the release job's needs and if" "$(cat "$SD/jobhead" 2>/dev/null)" "$(cat "$SD/want-jobhead")"
# A defaults: key (the workflow's or a job's) can set the shell a run step uses; the cases
# run the step with bash -e, as GitHub does when no shell is set.
if grep -q '^[[:space:]]*defaults:' "$WF"; then
  fail "the workflow has a defaults: key, which can change the step's shell: $(grep -n '^[[:space:]]*defaults:' "$WF" | head -1)"
else pass; fi

# Which awk the step runs: the first awk on its PATH (/usr/bin:/bin), links followed.
a="$(PATH=/usr/bin:/bin command -v awk)"
while [ -L "$a" ]; do l="$(readlink "$a")"; case "$l" in /*) a="$l" ;; *) a="$(dirname "$a")/$l" ;; esac; done
v="$("$a" --version 2>/dev/null </dev/null | head -1)"
[ -n "$v" ] || v="$("$a" -W version 2>&1 </dev/null | head -1)"
echo "test-release-latest: the step's awk is $a ($v)"

# ---- the stand-ins ---------------------------------------------------------------------------
STUBS="$T/stubs"; mkdir -p "$STUBS"
cat >"$STUBS/gh" <<'EOF'
#!/bin/bash
# Stand-in for gh. The release list: the case's JSON pages, each filtered with the real jq,
# strings printed raw, page after page, as gh --paginate --jq does. release create: its
# arguments recorded, then a failure when STUB_CREATE is FAIL (recorded first, so a step that
# goes on after it reads a release that looks made). releases/latest: the reads numbered in
# STUB_FAIL_READS (a space-separated list) fail; the others answer what GitHub made of the
# create, as STUB_AFTER says: honor (as asked), ignore-false (made this tag the latest
# anyway), ignore-true (left the previous one), lag1 (the previous one on the first read,
# then as asked), late-latest (the previous one on the first read, then this tag), FAIL
# (every read fails). Any other call is unexpected.
printf '%s\n' "$*" >>"$STUB_REC/gh.calls"
case "$1 $2" in
  "api --paginate")
    [ "$3" = "repos/$STUB_REPO/releases?per_page=100" ] && [ "$4" = --jq ] && [ "$#" = 5 ] || { echo "gh $*" >>"$STUB_REC/unexpected"; exit 99; }
    if [ "$STUB_LIST" = FAIL ]; then
      printf '%s\n' '{"message":"Bad credentials","documentation_url":"https://docs.github.com/rest","status":"401"}'
      echo "gh: Bad credentials (HTTP 401)" >&2; exit 1
    fi
    for p in "$STUB_PAGES"/page*.json; do "$STUB_JQ" -r "$5" "$p" || exit 1; done
    exit 0 ;;
  "release create")
    shift 2; printf '%s\n' "$@" >"$STUB_REC/create.args"
    for a in "$@"; do [ "$a" = --latest ] && : >"$STUB_REC/made-latest"; done
    if [ "$STUB_CREATE" = FAIL ]; then
      printf '%s\n' '{"message":"Validation Failed","status":"422"}'; echo "gh: Validation Failed (HTTP 422)" >&2; exit 1
    fi
    exit 0 ;;
  "api repos/$STUB_REPO/releases/latest")
    [ "$3" = --jq ] && [ "$4" = .tag_name ] && [ "$#" = 4 ] || { echo "gh $*" >>"$STUB_REC/unexpected"; exit 99; }
    [ -f "$STUB_REC/create.args" ] || { echo "releases/latest read before the create" >>"$STUB_REC/unexpected"; exit 99; }
    n=$(( $(cat "$STUB_REC/reads" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$STUB_REC/reads"
    case " $STUB_FAIL_READS " in
      *" $n "*) printf '%s\n' '{"message":"Bad Gateway","status":"502"}'; echo "gh: Bad Gateway (HTTP 502)" >&2; exit 1 ;;
    esac
    case "$STUB_AFTER" in
      FAIL) printf '%s\n' '{"message":"Server Error","status":"500"}'; echo "gh: Server Error (HTTP 500)" >&2; exit 1 ;;
      ignore-false) echo "$GITHUB_REF_NAME" ;;
      ignore-true) echo "$STUB_PREV" ;;
      lag1) if [ "$n" = 1 ] || [ ! -f "$STUB_REC/made-latest" ]; then echo "$STUB_PREV"; else echo "$GITHUB_REF_NAME"; fi ;;
      late-latest) if [ "$n" = 1 ]; then echo "$STUB_PREV"; else echo "$GITHUB_REF_NAME"; fi ;;
      *) if [ -f "$STUB_REC/made-latest" ]; then echo "$GITHUB_REF_NAME"; else echo "$STUB_PREV"; fi ;;
    esac
    exit 0 ;;
esac
echo "gh $*" >>"$STUB_REC/unexpected"; exit 99
EOF
printf '#!/bin/sh\nprintf "%%s\\n" "$*" >>"$STUB_REC/sleep.calls"\n' >"$STUBS/sleep"
chmod +x "$STUBS/gh" "$STUBS/sleep"

# pages CASE SPEC...: one JSON page per SPEC; a SPEC is a space-separated list of
# TAG[:draft][:pre] entries.
pages() {
  local d="$T/case/$1/pages" i=0 spec e tag dr pr first
  mkdir -p "$d"; shift
  for spec in "$@"; do
    i=$((i+1)); first=1
    { printf '['
      for e in $spec; do
        tag="${e%%:*}"; dr=false; pr=false
        case "$e" in *:draft*) dr=true ;; esac
        case "$e" in *:pre*) pr=true ;; esac
        [ "$first" = 1 ] || printf ','; first=0
        printf '{"tag_name":"%s","draft":%s,"prerelease":%s,"name":"x"}' "$tag" "$dr" "$pr"
      done
      printf ']\n'; } >"$d/page$(printf '%03d' "$i").json"
  done
}
# run CASE TAG [LIST]: runs the step for TAG (CANDIDATE as GitHub sets it: true when the tag
# holds a "-"); LIST FAIL makes the release list fail; AFTER=MODE before it sets what
# releases/latest answers after the create (the previous latest release is v0.6.0),
# FAIL_READS="N..." which reads of it fail, and CREATE=FAIL makes the create fail. Sets RC,
# OUT and ARGS (the create call's arguments on one line, or "none").
run() {
  local c="$1" tag="$2" list="${3:-ok}" w="$T/case/$1" cand=false
  case "$tag" in *-*) cand=true ;; esac
  mkdir -p "$w/rec" "$w/temp" "$w/pages" "$w/dist"
  : >"$w/dist/fastsecrets-x.tar.gz"; : >"$w/dist/SHA256SUMS"; : >"$w/dist/fastsecrets.rb"; : >"$w/install.sh"
  RC=0
  (cd "$w" && env -i PATH="$STUBS:/usr/bin:/bin" HOME="$w" LANG=C GH_TOKEN=stand-in-job-token \
      GITHUB_REF_NAME="$tag" GITHUB_REPOSITORY="$REPO_NAME" RUNNER_TEMP="$w/temp" CANDIDATE="$cand" \
      STUB_REC="$w/rec" STUB_REPO="$REPO_NAME" STUB_LIST="$list" STUB_PAGES="$w/pages" STUB_JQ="$JQ" \
      STUB_AFTER="${AFTER:-honor}" STUB_PREV=v0.6.0 STUB_FAIL_READS="${FAIL_READS:-}" STUB_CREATE="${CREATE:-ok}" \
      /bin/bash -e "$SD/run") >"$w/out" 2>&1 || RC=$?
  OUT="$(cat "$w/out")"
  if [ -f "$w/rec/create.args" ]; then ARGS="$(tr '\n' ' ' <"$w/rec/create.args")"; else ARGS=none; fi
  if [ -s "$w/rec/unexpected" ]; then fail "$c: a gh call the stand-in does not know: $(head -1 "$w/rec/unexpected")"; else pass; fi
}
# made CASE TAG FLAGS: the step passed, and the release was made with exactly these flags.
made() {
  eq "$1: exit" "$RC" 0
  eq "$1: the create call" "$ARGS" "$2 --verify-tag $3 --title $2 --generate-notes dist/fastsecrets-x.tar.gz dist/SHA256SUMS dist/fastsecrets.rb install.sh "
}
reads() { cat "$T/case/$1/rec/reads" 2>/dev/null || echo 0; }
sleeps() { local n; n="$(grep -c . "$T/case/$1/rec/sleep.calls" 2>/dev/null)"; echo "${n:-0}"; }

# ---- which flag ------------------------------------------------------------------------------
c="first-ever"; pages "$c" ""
run "$c" v1.0.0; made "$c" v1.0.0 --latest
c="newest"; pages "$c" "v0.6.0 v0.5.0 v0.4.1 v0.4.0"
run "$c" v1.0.0; made "$c" v1.0.0 --latest
c="older-line"; pages "$c" "v0.6.0 v0.5.0 v0.4.1"
run "$c" v0.5.1; made "$c" v0.5.1 --latest=false; has "$c: names the higher release" "$OUT" "v0.6.0"
c="older-patch-same-line"; pages "$c" "v1.0.1 v1.0.0"
run "$c" v1.0.0; made "$c" v1.0.0 --latest=false
c="numbers-not-text"; pages "$c" "v0.9.0"
run "$c" v0.10.0; made "$c" v0.10.0 --latest
c="numbers-not-text-2"; pages "$c" "v0.10.0"
run "$c" v0.9.1; made "$c" v0.9.1 --latest=false
c="rc-full-release-is-lower"; pages "$c" "v1.0.0-rc.1 v0.6.0"
run "$c" v1.0.0; made "$c" v1.0.0 --latest
c="rc-of-a-higher-version"; pages "$c" "v1.0.1-rc.1"
run "$c" v1.0.0; made "$c" v1.0.0 --latest=false
c="drafts-and-prereleases-ignored"; pages "$c" "v9.0.0:draft v8.0.0-rc.1:pre v2.0.0:pre v0.6.0"
run "$c" v1.0.0; made "$c" v1.0.0 --latest
c="junk-tags-ignored"; pages "$c" "latest v1 v1.2 1.5.0 v2.0.0.0 v3.0.0+meta vx.y.z v4.0.0- V5.0.0 v6.0.0.rc1"
run "$c" v1.0.0; made "$c" v1.0.0 --latest
c="same-version"; pages "$c" "v1.0.0 v0.6.0"
run "$c" v1.0.0; made "$c" v1.0.0 --latest
c="leading-zeros"; pages "$c" "v1.010.0"
run "$c" v1.9.0; made "$c" v1.9.0 --latest=false
c="leading-zeros-2"; pages "$c" "v01.2.0"
run "$c" v1.10.0; made "$c" v1.10.0 --latest
big=""; for i in $(seq 1 100); do big="$big v0.0.$i"; done
c="higher-on-page-two"; pages "$c" "$big" "v0.0.101 v5.0.0"
run "$c" v1.0.0; made "$c" v1.0.0 --latest=false; has "$c: names the higher release" "$OUT" "v5.0.0"
c="list-fails"; pages "$c" "v0.6.0"
run "$c" v1.0.0 FAIL
if [ "$RC" != 0 ]; then pass; else fail "$c: the step passed although the list failed"; fi
eq "$c: no release made" "$ARGS" none
has "$c: says why" "$OUT" "cannot list the releases of $REPO_NAME"
c="candidate"; pages "$c" "v0.6.0"
run "$c" v1.0.0-rc.1; made "$c" v1.0.0-rc.1 "--prerelease --latest=false"
eq "$c: no list read" "$(cat "$T/case/$c/rec/gh.calls")" "release create v1.0.0-rc.1 --verify-tag --prerelease --latest=false --title v1.0.0-rc.1 --generate-notes dist/fastsecrets-x.tar.gz dist/SHA256SUMS dist/fastsecrets.rb install.sh"
c="plain-tag-not-x-y-z"; pages "$c" "v0.6.0"
run "$c" v1.0.0+build1
if [ "$RC" != 0 ]; then pass; else fail "$c: a plain tag that is not vX.Y.Z was released"; fi
eq "$c: no release made" "$ARGS" none

# ---- the read-back after the create ----------------------------------------------------------
c="readback-newest"; pages "$c" "v0.6.0"
run "$c" v1.0.0; made "$c" v1.0.0 --latest
eq "$c: read once" "$(reads "$c")" 1; eq "$c: no wait" "$(sleeps "$c")" 0
has "$c: says so" "$OUT" "v1.0.0 is the latest release"
c="readback-older-line"; pages "$c" "v0.6.0"
run "$c" v0.5.1; made "$c" v0.5.1 --latest=false
eq "$c: read 3 times" "$(reads "$c")" 3; eq "$c: waited twice, 5 seconds each" "$(tr '\n' ' ' 2>/dev/null <"$T/case/$c/rec/sleep.calls")" "5 5 "
has "$c: says so" "$OUT" "the latest release is still 'v0.6.0' (0 of 3 reads failed)"
c="gh-made-the-older-line-latest"; pages "$c" "v0.6.0"
AFTER=ignore-false run "$c" v0.5.1
eq "$c: fails" "$RC" 1
eq "$c: at the first read" "$(reads "$c")" 1
eq "$c: the release was made with --latest=false" "$ARGS" "v0.5.1 --verify-tag --latest=false --title v0.5.1 --generate-notes dist/fastsecrets-x.tar.gz dist/SHA256SUMS dist/fastsecrets.rb install.sh "
has "$c: says why" "$OUT" "::error::v0.5.1 was released with --latest=false, but GitHub made it the latest release"
c="older-line-made-latest-on-a-later-read"; pages "$c" "v0.6.0"
AFTER=late-latest run "$c" v0.5.1
eq "$c: fails" "$RC" 1
eq "$c: read twice" "$(reads "$c")" 2
has "$c: says why" "$OUT" "::error::v0.5.1 was released with --latest=false, but GitHub made it the latest release"
c="gh-left-the-newest-unmarked"; pages "$c" "v0.6.0"
AFTER=ignore-true run "$c" v1.0.0
eq "$c: fails" "$RC" 1
eq "$c: read 5 times" "$(reads "$c")" 5; eq "$c: waited 4 times" "$(sleeps "$c")" 4
has "$c: says why" "$OUT" "::error::v1.0.0 was released with --latest, but the latest release is 'v0.6.0' (0 of 5 reads failed)"
c="unmarked-last-read-fails"; pages "$c" "v0.6.0"
AFTER=ignore-true FAIL_READS=5 run "$c" v1.0.0
eq "$c: fails" "$RC" 1
eq "$c: read 5 times" "$(reads "$c")" 5
has "$c: names the last release read, not the failed read's body" "$OUT" "::error::v1.0.0 was released with --latest, but the latest release is 'v0.6.0' (1 of 5 reads failed)"
c="readback-lags-once"; pages "$c" "v0.6.0"
AFTER=lag1 run "$c" v1.0.0; made "$c" v1.0.0 --latest
eq "$c: read twice" "$(reads "$c")" 2; eq "$c: waited once" "$(sleeps "$c")" 1
c="readback-fails-once"; pages "$c" "v0.6.0"
FAIL_READS=1 run "$c" v1.0.0; made "$c" v1.0.0 --latest
eq "$c: read twice" "$(reads "$c")" 2; eq "$c: waited once" "$(sleeps "$c")" 1
has "$c: says the read failed" "$OUT" "read 1 of 5 of the latest release failed (gh exit 1)"
has "$c: says so" "$OUT" "v1.0.0 is the latest release"
c="readback-fails-once-older-line"; pages "$c" "v0.6.0"
FAIL_READS=1 run "$c" v0.5.1; made "$c" v0.5.1 --latest=false
eq "$c: read 4 times" "$(reads "$c")" 4; eq "$c: waited 3 times, 5 seconds each" "$(tr '\n' ' ' 2>/dev/null <"$T/case/$c/rec/sleep.calls")" "5 5 5 "
has "$c: says so" "$OUT" "the latest release is still 'v0.6.0' (1 of 4 reads failed)"
c="readback-older-line-3-of-5-fail"; pages "$c" "v0.6.0"
FAIL_READS="1 3 5" run "$c" v0.5.1
eq "$c: fails" "$RC" 1
eq "$c: read 5 times" "$(reads "$c")" 5
has "$c: says why" "$OUT" "::error::v0.5.1 is released, but the latest release cannot be read back (gh exit 1; 3 of 5 reads failed)"
c="readback-fails"; pages "$c" "v0.6.0"
AFTER=FAIL run "$c" v1.0.0
eq "$c: fails" "$RC" 1
eq "$c: read 5 times" "$(reads "$c")" 5; eq "$c: waited 4 times" "$(sleeps "$c")" 4
has "$c: says why" "$OUT" "::error::v1.0.0 is released, but the latest release cannot be read back (gh exit 1; 5 of 5 reads failed)"
c="readback-fails-older-line"; pages "$c" "v0.6.0"
AFTER=FAIL run "$c" v0.5.1
eq "$c: fails" "$RC" 1
eq "$c: read 5 times" "$(reads "$c")" 5; eq "$c: waited 4 times" "$(sleeps "$c")" 4
has "$c: says why" "$OUT" "::error::v0.5.1 is released, but the latest release cannot be read back (gh exit 1; 5 of 5 reads failed)"
# A create that fails stops the step: no read back, and the step fails.
c="create-fails"; pages "$c" "v0.6.0"
CREATE=FAIL run "$c" v1.0.0
eq "$c: fails" "$RC" 1
eq "$c: no read" "$(reads "$c")" 0
c="create-fails-candidate"; pages "$c" "v0.6.0"
CREATE=FAIL run "$c" v1.0.0-rc.1
eq "$c: fails" "$RC" 1
eq "$c: no read" "$(reads "$c")" 0
c="candidate-not-read-back"; pages "$c" "v0.6.0"
AFTER=ignore-false run "$c" v1.0.0-rc.1; made "$c" v1.0.0-rc.1 "--prerelease --latest=false"
eq "$c: no read" "$(reads "$c")" 0
finish
