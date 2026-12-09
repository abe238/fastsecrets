#!/bin/bash
# The step "The tag still names the commit this run built" of .github/workflows/release.yml,
# run here. It stands right before `gh release create` in the release job and right before
# `cargo publish` in the crates-io job, and fails the job when the remote tag no longer names
# the commit the run checked out (a tag moved or deleted after the push). A workflow cannot
# run here, so the test reads the step out of both jobs of the file as it is (never a copy),
# checks the two scripts are the same and where each step stands, and runs the script the
# way GitHub runs a step with no `shell:` (`bash -e FILE`), with a cleared environment, in a
# checkout of a local bare repository that stands in for the remote (no network). Cases: a
# light tag, an annotated tag, release candidates, a moved light and a moved annotated tag,
# a deleted tag, refs that only end like the tag, and a remote that cannot be read.
#   RELEASE_YML=FILE   run it on another copy of the workflow (an older commit's, to compare)
. "$(dirname "$0")/lib.sh"

WF="${RELEASE_YML:-$TESTS/../../.github/workflows/release.yml}"
STEP="The tag still names the commit this run built"
[ -f "$WF" ] || { fail "no workflow at $WF"; finish; exit 1; }

# ---- the step in a job: $1/steps (index and first line of each step), $1/index, $1/keys,
# $1/if, $1/run, $1/other, $1/found ----
extract() {
  mkdir -p "$2"
  awk -v job="$1" -v dir="$2" -v want="$STEP" '
    $0 ~ ("^  " job ":[ ]*$") { inj = 1; next }
    inj && /^  [^ #]/ { inj = 0 }
    !inj { next }
    /^      - / {
      n++; s = $0; sub(/^      - /, "", s); print n " " s > (dir "/steps")
      step = (s == "name: " want); if (step) { found++; print n > (dir "/index") }
      inrun = 0; next
    }
    !step { next }
    inrun {
      if ($0 ~ /^[ ]*$/) { print "" > (dir "/run"); next }
      if ($0 ~ /^          /) { print substr($0, 11) > (dir "/run"); next }
      inrun = 0
    }
    /^[ ]*#/ || /^[ ]*$/ { next }
    /^        run: \|[ ]*$/ { inrun = 1; print "run" > (dir "/keys"); next }
    /^        [A-Za-z_-]+:/ {
      s = $0; sub(/^ +/, "", s); k = s; sub(/:.*/, "", k); print k > (dir "/keys")
      if (k == "if") { sub(/^if:[ ]*/, "", s); print s > (dir "/if") }
      next
    }
    { print > (dir "/other") }
    END { print found + 0 > (dir "/found") }
  ' "$WF"
}
# step_at DIR N: the first line of step N of the job ("" when there is none).
step_at() { awk -v n="$2" '$1 == n { sub(/^[0-9]+ /, ""); print }' "$1/steps" 2>/dev/null; }
# checkout_at DIR: the step index of the job's actions/checkout (0 when there is none).
checkout_at() { awk '$2 == "uses:" && $3 ~ /^actions\/checkout@/ { print $1; exit }' "$1/steps" 2>/dev/null; }

R="$T/release"; C="$T/crates"
extract release "$R"; extract crates-io "$C"
eq "one such step in the release job" "$(cat "$R/found" 2>/dev/null)" 1
eq "one such step in the crates-io job" "$(cat "$C/found" 2>/dev/null)" 1
[ -s "$R/run" ] && [ -s "$C/run" ] || { fail "the step has no run: | block in one of the jobs"; finish; exit 1; }
yes "the two jobs run the same script" cmp -s "$R/run" "$C/run"
eq "the release job's step: run only" "$(tr '\n' ' ' <"$R/keys" 2>/dev/null)" "run "
eq "the crates-io job's step: if and run" "$(tr '\n' ' ' <"$C/keys" 2>/dev/null)" "if run "
eq "the crates-io step runs when cargo publish does" "$(cat "$C/if" 2>/dev/null)" "steps.check.outputs.skip != 'true'"
eq "and cargo publish has the same if" "$(awk '/^      - name: cargo publish[ ]*$/ { p = 1; next } p && /^        if:/ { sub(/^        if:[ ]*/, ""); print; exit }' "$WF")" "steps.check.outputs.skip != 'true'"
[ -f "$R/other" ] && fail "the release job's step has a line this test does not know: $(head -1 "$R/other")"
[ -f "$C/other" ] && fail "the crates-io job's step has a line this test does not know: $(head -1 "$C/other")"
# shellcheck disable=SC2016
grep -q -F '${{' "$R/run" && fail "the step's script holds \${{, which GitHub fills in and this test does not"
ri="$(cat "$R/index" 2>/dev/null)"; ci="$(cat "$C/index" 2>/dev/null)"
eq "in the release job it comes right before the GitHub Release" "$(step_at "$R" $((ri + 1)))" "name: GitHub Release"
eq "in the crates-io job right before cargo publish" "$(step_at "$C" $((ci + 1)))" "name: cargo publish"
yes "and after the release job's checkout" test "$(checkout_at "$R")" -gt 0 -a "$(checkout_at "$R")" -lt "$ri"
yes "and after the crates-io job's checkout" test "$(checkout_at "$C")" -gt 0 -a "$(checkout_at "$C")" -lt "$ci"

# ---- a remote and a checkout of the commit a run built ----
O="$T/origin.git"; W="$T/work"; CO="$T/checkout"
git init -q --bare "$O"
git init -q "$W"
git -C "$W" commit -q --allow-empty -m A; A="$(git -C "$W" rev-parse HEAD)"
git -C "$W" commit -q --allow-empty -m B; B="$(git -C "$W" rev-parse HEAD)"
git -C "$W" remote add origin "$O"; git -C "$W" push -q origin HEAD:refs/heads/main 2>/dev/null
git clone -q "$O" "$CO" 2>/dev/null; git -C "$CO" checkout -q --detach "$A"
yes "setup: the checkout is at the commit the run built" test "$(git -C "$CO" rev-parse HEAD)" = "$A"
GITDIR="$(dirname "$(command -v git)")"
# run TAG: the step for TAG in the checkout; sets RC and OUT.
run() {
  RC=0
  OUT="$(cd "$CO" && env -i PATH="$GITDIR:/usr/bin:/bin" HOME="$HOME" LANG=C GITHUB_REF_NAME="$1" \
    /bin/bash -e "$R/run" 2>&1)" || RC=$?
}
# pushtag ARGS...: git tag ARGS... in the work repository, then push that tag (forced).
pushtag() { git -C "$W" tag "$@" >/dev/null && git -C "$W" push -q -f origin "refs/tags/${*: -2:1}" 2>/dev/null; }

c=light; pushtag v1.0.0 "$A"
run v1.0.0; eq "$c: passes" "$RC" 0; has "$c: says so" "$OUT" "the tag v1.0.0 names $A, the commit this run built"
c=annotated; pushtag -a -m "v1.0.1" v1.0.1 "$A"
no "setup: the annotated tag's object is not the commit" test "$(git -C "$W" rev-parse v1.0.1)" = "$A"
run v1.0.1; eq "$c: passes (its peeled commit)" "$RC" 0; has "$c: says so" "$OUT" "the tag v1.0.1 names $A"
c=candidate-annotated; pushtag -a -m "v1.0.2-rc.1" v1.0.2-rc.1 "$A"
run v1.0.2-rc.1; eq "$c: passes" "$RC" 0
c=candidate-light; pushtag v1.0.2-rc.2 "$A"
run v1.0.2-rc.2; eq "$c: passes" "$RC" 0
c=moved-light; pushtag v1.0.3 "$A"; pushtag -f v1.0.3 "$B"
run v1.0.3; eq "$c: fails" "$RC" 1
has "$c: names both commits" "$OUT" "::error::the tag v1.0.3 names $B, but this run built $A: nothing is published"
c=moved-annotated; pushtag -a -m "v1.0.4" v1.0.4 "$A"; pushtag -f -a -m "v1.0.4 again" v1.0.4 "$B"
run v1.0.4; eq "$c: fails" "$RC" 1
has "$c: names both commits" "$OUT" "::error::the tag v1.0.4 names $B, but this run built $A"
c=deleted; pushtag v1.0.5 "$A"; git -C "$W" push -q origin :refs/tags/v1.0.5 2>/dev/null
run v1.0.5; eq "$c: fails" "$RC" 1
has "$c: says the tag is gone" "$OUT" "::error::the tag v1.0.5 is gone from the remote; this run built $A: nothing is published"
# ls-remote matches a pattern against the end of a ref name: a branch or a tag whose name
# only ends like the tag is listed too, and is never taken for it.
c=look-alikes; pushtag v1.0.6 "$A"
git -C "$W" push -q origin "$B:refs/heads/refs/tags/v1.0.6" "$B:refs/tags/x/refs/tags/v1.0.6" 2>/dev/null
has "setup: ls-remote lists a look-alike for the tag's pattern" "$(git -C "$CO" ls-remote origin refs/tags/v1.0.6)" "refs/heads/refs/tags/v1.0.6"
run v1.0.6; eq "$c: the tag itself decides (passes)" "$RC" 0
c=look-alikes-only; git -C "$W" push -q origin "$A:refs/heads/refs/tags/v1.0.7" "$A:refs/tags/x/refs/tags/v1.0.7" 2>/dev/null
run v1.0.7; eq "$c: no tag, only look-alikes at the built commit (fails)" "$RC" 1
has "$c: says the tag is gone" "$OUT" "::error::the tag v1.0.7 is gone from the remote"
c=unreadable; git -C "$CO" remote set-url origin "$T/no-such.git"
run v1.0.0; eq "$c: fails" "$RC" 1
has "$c: says why" "$OUT" "::error::cannot read the tag v1.0.0 from the remote: nothing is published"
git -C "$CO" remote set-url origin "$O"
finish
