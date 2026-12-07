#!/bin/bash
# tests/install-local.sh BINARY - install.sh end to end against a local file:// release.
#
# Packages BINARY with scripts/package.sh, writes SHA256SUMS, runs install.sh (under dash
# when it is installed, else sh) into a temp prefix, then, as a first-time user with a temp
# HOME: init (software key), set, get, run, verify. Also: a tarball whose sha256 does not
# match is refused and installs nothing. Sandbox only: temp HOME, temp prefix, failing
# stand-ins for launchctl, crontab, security, osascript, pbcopy, pbpaste and sudo. Needs
# age and git.
# ok is always true, so A && ok || bad is the intended if-else.
# shellcheck disable=SC2015
set -uo pipefail
[ $# -eq 1 ] || { echo "usage: $0 BINARY" >&2; exit 2; }
R="$(cd "$(dirname "$0")/.." && pwd)"
case "$1" in /*) BINARY="$1" ;; *) BINARY="$PWD/$1" ;; esac
AGE="$(PATH="$PATH:/opt/homebrew/bin:/usr/local/bin" command -v age)" || { echo "install-local: needs age" >&2; exit 1; }
W="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-install-test.XXXXXX")"
trap 'rm -rf "$W"' EXIT

case "$(uname -s)/$(uname -m)" in
  Darwin/arm64) T=aarch64-apple-darwin ;; Darwin/x86_64) T=x86_64-apple-darwin ;;
  Linux/x86_64) T=x86_64-unknown-linux-musl ;; Linux/aarch64) T=aarch64-unknown-linux-musl ;;
  *) echo "install-local: no release target for this machine" >&2; exit 1 ;;
esac

FAIL=0; PASS=0
ok() { PASS=$((PASS+1)); }
bad() { FAIL=$((FAIL+1)); echo "  FAIL [install-local] $*" >&2; }

"$R/scripts/package.sh" "$T" "$BINARY" "$W/rel" >/dev/null || { echo "install-local: packaging failed" >&2; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then (cd "$W/rel" && sha256sum "fastsecrets-$T.tar.gz" >SHA256SUMS)
else (cd "$W/rel" && shasum -a 256 "fastsecrets-$T.tar.gz" >SHA256SUMS); fi

mkdir -p "$W/home" "$W/stubs"
for c in security launchctl crontab osascript pbcopy pbpaste sudo; do
  printf '#!/bin/sh\nexit 1\n' >"$W/stubs/$c"; chmod +x "$W/stubs/$c"
done
printf '[user]\n\tname = fastsecrets test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n' >"$W/gitconfig"
E=(env -i HOME="$W/home" PATH="$W/stubs:$(dirname "$AGE"):/usr/bin:/bin" TMPDIR="$W" FASTSECRETS_BACKEND=age
   GIT_CONFIG_GLOBAL="$W/gitconfig" GIT_CONFIG_NOSYSTEM=1)
SH="sh"; command -v dash >/dev/null 2>&1 && SH="$(command -v dash)"

"${E[@]}" FASTSECRETS_BASE_URL="file://$W/rel" "$SH" "$R/install.sh" --prefix "$W/prefix" 2>"$W/install.err" \
  && ok || bad "install.sh failed: $(tail -1 "$W/install.err")"
F="$W/prefix/bin/fastsecrets"
[ -x "$F" ] && [ -x "$W/prefix/libexec/fastsecrets/fastsecrets-init" ] && ok || bad "the layout is not bin/ + libexec/fastsecrets/"
"${E[@]}" "$F" init --file >/dev/null 2>"$W/init.err" && ok || bad "init: $(tail -1 "$W/init.err")"
printf 'dummy-install-value' | "${E[@]}" "$F" set DEMO_TOKEN 2>"$W/set.err" && ok || bad "set: $(tail -1 "$W/set.err")"
[ "$("${E[@]}" "$F" get DEMO_TOKEN 2>/dev/null)" = dummy-install-value ] && ok || bad "get did not read back the value"
# shellcheck disable=SC2016
"${E[@]}" "$F" run DEMO_TOKEN -- sh -c 'test "$DEMO_TOKEN" = dummy-install-value' && ok || bad "run"
"${E[@]}" "$F" verify --offline >"$W/verify.out" 2>&1 && ok || bad "verify: $(grep -i problem "$W/verify.out" | head -3)"

mkdir -p "$W/bad"; cp "$W/rel/fastsecrets-$T.tar.gz" "$W/bad/"
printf '%064d  fastsecrets-%s.tar.gz\n' 0 "$T" >"$W/bad/SHA256SUMS"
if "${E[@]}" FASTSECRETS_BASE_URL="file://$W/bad" "$SH" "$R/install.sh" --prefix "$W/prefix2" 2>"$W/bad.err"; then
  bad "a sha256 mismatch was installed"
else
  grep -q 'sha256 mismatch' "$W/bad.err" && ok || bad "a mismatch failed for another reason: $(tail -1 "$W/bad.err")"
fi
[ ! -e "$W/prefix2/bin/fastsecrets" ] && ok || bad "a mismatched tarball left files behind"

echo "install-local: $PASS passed, $FAIL failed ($SH, $T)"
[ "$FAIL" = 0 ]
