#!/bin/bash
# tests/install-local.sh BINARY - install.sh end to end against a local file:// release.
#
# Packages BINARY with scripts/package.sh, writes SHA256SUMS, runs install.sh (under dash
# when it is installed, else sh) into a temp prefix, then, as a first-time user with a temp
# HOME: init (software key), set, get, run, verify. Also: a tarball whose sha256 does not
# match is refused and installs nothing. One folder per version (plan D12): installs over
# other versions keep the new folder and the one in use until now, flat 0.x files are never
# touched, an install stopped before the binary's rename leaves the old one working, an
# old-layout (0.6.x) tarball installs flat as v0.6.0's installer does, and the updater of
# v0.6.0 (from the tag, unchanged, network calls answered by local stand-ins) finishes into
# this layout for the tarball and cargo kinds. Also: the installer's 10-second limit on asking
# a binary 'version' (stand-ins that hang or are killed), and scripts/check-package.sh on a
# fresh package and on one with a ._ member. Sandbox only: temp HOME, temp prefix, failing
# stand-ins for launchctl, crontab, security, osascript, pbcopy, pbpaste and sudo. Needs
# git.
# ok is always true, so A && ok || bad is the intended if-else.
# shellcheck disable=SC2015
set -uo pipefail
[ $# -eq 1 ] || { echo "usage: $0 BINARY" >&2; exit 2; }
R="$(cd "$(dirname "$0")/.." && pwd)"
case "$1" in /*) BINARY="$1" ;; *) BINARY="$PWD/$1" ;; esac
W="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-install-test.XXXXXX")"
trap 'rm -rf "$W"' EXIT
# The physical path: the updater names its prefix with pwd -P (macOS: /var is a link).
W="$(cd "$W" && pwd -P)"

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

mkdir -p "$W/home" "$W/stubs" "$W/decoys"
for c in security launchctl crontab osascript pbcopy pbpaste sudo tmutil fdesetup; do
  printf '#!/bin/sh\nexit 1\n' >"$W/stubs/$c"; chmod +x "$W/stubs/$c"
done
# Nothing here runs stock age: decoys named age, age-keygen and age-plugin-se come first on
# every PATH below and write each start, with its arguments, to $W/decoys.log (checked
# empty at the end).
for c in age age-keygen age-plugin-se; do
  printf '#!/bin/sh\nprintf "%%s\\n" "${0##*/} $*" >>"%s/decoys.log"\nexit 1\n' "$W" >"$W/decoys/$c"; chmod +x "$W/decoys/$c"
done
printf '[user]\n\tname = fastsecrets test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n' >"$W/gitconfig"
E=(env -i HOME="$W/home" PATH="$W/decoys:$W/stubs:/usr/bin:/bin" TMPDIR="$W" FASTSECRETS_BACKEND=age
   GIT_CONFIG_GLOBAL="$W/gitconfig" GIT_CONFIG_NOSYSTEM=1)
SH="sh"; command -v dash >/dev/null 2>&1 && SH="$(command -v dash)"

"${E[@]}" FASTSECRETS_BASE_URL="file://$W/rel" "$SH" "$R/install.sh" --prefix "$W/prefix" 2>"$W/install.err" \
  && ok || bad "install.sh failed: $(tail -1 "$W/install.err")"
F="$W/prefix/bin/fastsecrets"
VER="$(cat "$R/libexec/fastsecrets/VERSION")"
[ -x "$F" ] && [ -x "$W/prefix/libexec/fastsecrets/$VER/fastsecrets-init" ] && ok || bad "the layout is not bin/ + libexec/fastsecrets/$VER/"
[ "$(ls "$W/prefix/libexec/fastsecrets")" = "$VER" ] && ok || bad "libexec/fastsecrets holds more than the version folder: $(ls "$W/prefix/libexec/fastsecrets" | tr '\n' ' ')"
"${E[@]}" "$F" init --file >/dev/null 2>"$W/init.err" && ok || bad "init: $(tail -1 "$W/init.err")"
[ "$(git -C "$W/home/.fastsecrets/store" show HEAD:format 2>/dev/null)" = 1 ] && ok || bad "init did not commit the format file (plan D9)"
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

# ---- one folder per version (plan D12) ----------------------------------------------------
SKIPS=""
# The legs that read tag v0.6.0. In CI (CI set and non-empty, ci.yml fetches the tag) a
# missing tag fails the test; elsewhere it is a visible SKIPPED line.
no_tag() {
  if [ -n "${CI:-}" ]; then bad "tag v0.6.0 is not in this checkout: $1 could not run"
  else SKIPS="$SKIPS $1(no tag v0.6.0 in this checkout)"; fi
}
sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
sums() { (cd "$1" && sha "fastsecrets-$T.tar.gz" >SHA256SUMS); }
# mkrel OUTDIR VERSION: the real tarball repacked with its version folder renamed to VERSION
# (and its VERSION file saying so), and a stand-in binary that reports VERSION: install.sh
# reads the version in use from what the installed binary says. mkrel OUTDIR flat: the
# helpers flat in libexec/fastsecrets/, the layout of the releases up to 0.6.x.
# A third argument: the version the stand-in binary reports instead (a mismatched release).
mkrel() {
  local out="$1" v="$2" x="$W/repack" l r="${3:-$2}"
  rm -rf "$x"; mkdir -p "$x" "$out"
  tar -xzf "$W/rel/fastsecrets-$T.tar.gz" -C "$x"
  l="$x/fastsecrets-$T/libexec/fastsecrets"
  if [ "$v" = flat ]; then mv "$l/$VER"/* "$l/"; rmdir "$l/$VER"
  else
    mv "$l/$VER" "$l/$v"; printf '%s\n' "$v" >"$l/$v/VERSION"
    printf '#!/bin/sh\n[ "$1" = version ] && { echo "fastsecrets %s"; exit 0; }\nexit 1\n' "$r" >"$x/fastsecrets-$T/bin/fastsecrets"
  fi
  (cd "$x" && tar -czf "$out/fastsecrets-$T.tar.gz" "fastsecrets-$T")
  sums "$out"; rm -rf "$x"
}
# inst RELDIR PREFIX [INSTALLER]: install.sh (this checkout's, or INSTALLER) from a local release.
inst() { "${E[@]}" FASTSECRETS_BASE_URL="file://$1" "$SH" "${3:-$R/install.sh}" --prefix "$2"; }
folders() { (cd "$1/libexec/fastsecrets" && for d in *; do [ -d "$d" ] && printf '%s ' "$d"; done); }
# The hashes of the files directly in libexec/fastsecrets (the flat 0.x layout).
flatsums() { (cd "$1/libexec/fastsecrets" && find . -maxdepth 1 -type f | sort | while read -r f; do sha "$f"; done); }
# The hashes of every file in one folder.
dirsums() { (cd "$1" && find . -type f | sort | while read -r f; do sha "$f"; done); }
# leftover PREFIX VERSION: what an install of VERSION that stopped before its switch leaves:
# that version's helper folder, and the binary not replaced.
leftover() {
  local x="$W/left"
  rm -rf "$x"; mkdir -p "$x" "$1/libexec/fastsecrets"
  tar -xzf "$W/rel-$2/fastsecrets-$T.tar.gz" -C "$x"
  mv "$x/fastsecrets-$T/libexec/fastsecrets/$2" "$1/libexec/fastsecrets/$2"; rm -rf "$x"
}
for v in 0.0.1 0.0.2 0.0.3 0.0.5-rc.1 0.0.7 0.0.8 0.0.9; do mkrel "$W/rel-$v" "$v"; done

P="$W/up"; L="$P/libexec/fastsecrets"
# Made-up flat 0.x files and a folder that looks like a version but whose VERSION is not its
# name: never removed, never changed.
mkdir -p "$L/0.0.0"
printf '0.5.0\n' >"$L/VERSION"; printf '# made-up 0.x script\n' >"$L/fastsecrets-sync"
printf '# made-up 0.x lib\n' >"$L/_fastsecrets-lib"; printf '9.9.9\n' >"$L/0.0.0/VERSION"
flat_before="$(cd "$L" && sha VERSION fastsecrets-sync _fastsecrets-lib 0.0.0/VERSION)"

inst "$W/rel-0.0.1" "$P" 2>"$W/up.err" && ok || bad "install of 0.0.1: $(tail -1 "$W/up.err")"
inst "$W/rel-0.0.2" "$P" 2>"$W/up.err" && ok || bad "install of 0.0.2 over 0.0.1: $(tail -1 "$W/up.err")"
[ "$(folders "$P")" = "0.0.0 0.0.1 0.0.2 " ] && ok || bad "after 0.0.2 over 0.0.1, folders: $(folders "$P")"
[ "$("${E[@]}" "$P/bin/fastsecrets" version 2>/dev/null)" = "fastsecrets 0.0.2" ] && ok || bad "the binary does not answer after an install over another version"
# The third version: the oldest goes, this version and the one in use until now stay.
inst "$W/rel" "$P" 2>"$W/up.err" && ok || bad "install of $VER over 0.0.2: $(tail -1 "$W/up.err")"
[ "$(folders "$P")" = "0.0.0 0.0.2 $VER " ] && ok || bad "after the third install, folders: $(folders "$P")"
grep -q "removed the old helper scripts in $L/0.0.1" "$W/up.err" && ok || bad "the removal was not reported: $(cat "$W/up.err")"
"${E[@]}" "$P/bin/fastsecrets" help 2>&1 | grep -q "^fastsecrets $VER - " && ok || bad "the binary does not run its own version's help"
[ "$flat_before" = "$(cd "$L" && sha VERSION fastsecrets-sync _fastsecrets-lib 0.0.0/VERSION)" ] && ok || bad "a flat 0.x file or a non-version folder changed"
echo "install-local: ran three installs in a row: folders now $(folders "$P")"
# (e) Again, the same version: that one folder stays, the others go.
inst "$W/rel" "$P" 2>"$W/up.err" && ok || bad "(e) reinstall of $VER: $(tail -1 "$W/up.err")"
[ "$(folders "$P")" = "0.0.0 $VER " ] && ok || bad "(e) after a reinstall, folders: $(folders "$P")"
[ "$flat_before" = "$(cd "$L" && sha VERSION fastsecrets-sync _fastsecrets-lib 0.0.0/VERSION)" ] && ok || bad "(e) a flat 0.x file or a non-version folder changed"
echo "install-local: ran (e) a reinstall of the same version: folders now $(folders "$P")"

# (a) An install that stops before the switch (the binary's rename fails): nonzero, and the
# old binary still runs its own helpers; no folder was removed. A later install then keeps
# the folder of the version in use (asked of the binary), not the never-used leftover.
G="$W/gap"
inst "$W/rel-0.0.9" "$G" 2>/dev/null && inst "$W/rel" "$G" 2>/dev/null && ok || bad "(a) test setup: installs of 0.0.9 and $VER"
[ "$(folders "$G")" = "0.0.9 $VER " ] && ok || bad "(a) test setup: folders: $(folders "$G")"
cmp -s "$G/bin/fastsecrets" "$BINARY" || bad "(a) test setup: the installed binary is not this build"
if [ "$(id -u)" = 0 ]; then
  SKIPS="$SKIPS (a)stopped-install(root ignores a read-only folder)"
else
  chmod 555 "$G/bin"
  if inst "$W/rel-0.0.7" "$G" 2>"$W/stop.err"; then bad "(a) an install whose binary could not be written exited 0"; else ok; fi
  chmod 755 "$G/bin"
  grep -q "cannot write $G/bin/fastsecrets" "$W/stop.err" && ok || bad "(a) the stop was for another reason: $(tail -1 "$W/stop.err")"
  cmp -s "$G/bin/fastsecrets" "$BINARY" && ok || bad "(a) the old binary was replaced"
  "${E[@]}" "$G/bin/fastsecrets" help 2>&1 | grep -q "^fastsecrets $VER - " && ok || bad "(a) after a stopped install the old binary does not run its own helpers"
  [ "$(folders "$G")" = "0.0.7 0.0.9 $VER " ] && ok || bad "(a) a stopped install removed a folder: $(folders "$G")"
  inuse_before="$(dirsums "$G/libexec/fastsecrets/$VER")"
  inst "$W/rel-0.0.8" "$G" 2>"$W/gap.err" && ok || bad "(a) install of 0.0.8: $(tail -1 "$W/gap.err")"
  [ "$(folders "$G")" = "$VER 0.0.8 " ] || [ "$(folders "$G")" = "0.0.8 $VER " ] && ok || bad "(a) after 0.0.8, folders: $(folders "$G")"
  [ "$inuse_before" = "$(dirsums "$G/libexec/fastsecrets/$VER")" ] && ok || bad "(a) the folder in use changed"
  echo "install-local: ran (a) a stopped install of 0.0.7, then 0.0.8: folders now $(folders "$G")"
fi

# (b) The old binary is a flat 0.x one (it reports 0.5.9; there is no folder of that name):
# only the new folder stays, the flat files are untouched, a stopped install's leftover goes.
B="$W/flat0"; mkdir -p "$B/bin" "$B/libexec/fastsecrets"
# 0.6.0-shaped flat files: its sync script sources its lib and runs its load, as 0.6.0's do;
# here they only leave a mark, so the old job's line shows which code it ran (T14).
printf '0.5.9\n' >"$B/libexec/fastsecrets/VERSION"
printf '# made-up 0.x lib\nOLD_LIB=yes\n' >"$B/libexec/fastsecrets/_fastsecrets-lib"
printf '#!/bin/bash\n# made-up 0.x script\nBIN="$(cd "$(dirname "$0")" && pwd)"\n. "$BIN/_fastsecrets-lib"\n[ "$1" = run ] && [ "$OLD_LIB" = yes ] && exec "$BIN/fastsecrets-load"\nexit 1\n' \
  >"$B/libexec/fastsecrets/fastsecrets-sync"
printf '#!/bin/bash\n# made-up 0.x load\nprintf "the 0.x load ran\\n" >"%s/flat0-old-job"\n' "$W" >"$B/libexec/fastsecrets/fastsecrets-load"
chmod 755 "$B/libexec/fastsecrets/fastsecrets-sync" "$B/libexec/fastsecrets/fastsecrets-load"
printf '#!/bin/sh\necho "fastsecrets 0.5.9"\n' >"$B/bin/fastsecrets"; chmod 755 "$B/bin/fastsecrets"
leftover "$B" 0.0.3; before="$(flatsums "$B")"
inst "$W/rel" "$B" 2>"$W/b.err" && ok || bad "(b) install over a flat 0.x install: $(tail -1 "$W/b.err")"
[ "$(folders "$B")" = "$VER " ] && ok || bad "(b) folders: $(folders "$B")"
[ "$before" = "$(flatsums "$B")" ] && ok || bad "(b) a flat 0.x file changed"
# The 0.6.0 job's line, as its cron line or LaunchAgent runs it: the old script, still there.
"${E[@]}" /bin/bash "$B/libexec/fastsecrets/fastsecrets-sync" run >/dev/null 2>&1 \
  && [ "$(cat "$W/flat0-old-job" 2>/dev/null)" = "the 0.x load ran" ] && ok || bad "(b) the 0.6.0 job did not run the 0.x script"
echo "install-local: ran (b) an install over a flat 0.x install with a leftover: folders now $(folders "$B")"

# (c) No binary at all: a fresh prefix with a leftover from a stopped first install.
C="$W/fresh"; leftover "$C" 0.0.3
inst "$W/rel" "$C" 2>"$W/c.err" && ok || bad "(c) install with no old binary: $(tail -1 "$W/c.err")"
[ "$(folders "$C")" = "$VER " ] && ok || bad "(c) folders: $(folders "$C")"
echo "install-local: ran (c) no old binary, a leftover folder: folders now $(folders "$C")"

# (d) The old binary fails, or prints nothing: as (c), and the install still succeeds.
for kind in fails silent; do
  D="$W/bin-$kind"; inst "$W/rel-0.0.2" "$D" 2>/dev/null || bad "(d) test setup: install of 0.0.2"
  case "$kind" in
    fails) printf '#!/bin/sh\necho "fastsecrets 0.0.2"\nexit 1\n' >"$D/bin/fastsecrets" ;;
    silent) printf '#!/bin/sh\nexit 0\n' >"$D/bin/fastsecrets" ;;
  esac
  inst "$W/rel" "$D" 2>"$W/d.err" && ok || bad "(d) install over a binary that $kind: $(tail -1 "$W/d.err")"
  [ "$(folders "$D")" = "$VER " ] && ok || bad "(d) $kind: folders: $(folders "$D")"
  echo "install-local: ran (d) an old binary that $kind: folders now $(folders "$D")"
done

# A release whose binary reports another version than its helper folder: refused before
# anything is written; the prefix stays exactly as it was.
snap() { (cd "$1" && find . | sort | while read -r f; do if [ -f "$f" ]; then printf '%s %s %s\n' "$(ls -ld "$f" | cut -c1-10)" "$f" "$(sha "$f" | cut -d' ' -f1)"; else printf '%s %s\n' "$(ls -ld "$f" | cut -c1-10)" "$f"; fi; done); }
mkrel "$W/rel-mismatch" 0.0.4 9.9.9
M="$W/mism"; inst "$W/rel-0.0.2" "$M" 2>/dev/null || bad "mismatch: test setup: install of 0.0.2"
before="$(snap "$M")"
if inst "$W/rel-mismatch" "$M" 2>"$W/mism.err"; then bad "a binary of another version than its folder was installed"; else ok; fi
grep -q "reports version '9.9.9' but its helper folder is 0.0.4; nothing installed" "$W/mism.err" && ok || bad "mismatch: another reason: $(tail -1 "$W/mism.err")"
[ "$before" = "$(snap "$M")" ] && ok || bad "mismatch: the prefix changed"
echo "install-local: ran a release whose binary reports 9.9.9 in folder 0.0.4: refused, prefix unchanged"

# package.sh refuses a binary that reports another version than libexec/fastsecrets/VERSION.
printf '#!/bin/sh\necho "fastsecrets 9.9.9"\n' >"$W/wrong-bin"; chmod 755 "$W/wrong-bin"
if "$R/scripts/package.sh" "$T" "$W/wrong-bin" "$W/rel-wrong" 2>"$W/pkg.err" >/dev/null; then bad "package.sh packed a binary of another version"; else ok; fi
grep -q "reports version '9.9.9' but libexec/fastsecrets/VERSION is $VER" "$W/pkg.err" && ok || bad "package.sh: another reason: $(cat "$W/pkg.err")"
[ ! -e "$W/rel-wrong/fastsecrets-$T.tar.gz" ] && ok || bad "package.sh left a tarball"
echo "install-local: ran package.sh with a binary that reports 9.9.9: refused"

# package.sh refuses a test build: a binary built with the test feature and a test-keys chip
# helper each carry a marker text (src/hidden.rs, chip-helper/main.swift); stand-ins hold it.
# pkg_refused WHAT TEXT TARGET BINARY [HELPER]: package.sh exits nonzero, says TEXT, packs nothing.
pkg_refused() {
  local what="$1" text="$2"; shift 2
  rm -rf "$W/rel-refused"
  if "$R/scripts/package.sh" "$1" "$2" "$W/rel-refused" ${3+"$3"} 2>"$W/pkg.err" >/dev/null; then bad "package.sh packed $what"; else ok; fi
  grep -q "$text" "$W/pkg.err" && ok || bad "package.sh, $what: another reason: $(cat "$W/pkg.err")"
  [ ! -e "$W/rel-refused" ] && ok || bad "package.sh, $what: left an output folder"
}
printf '#!/bin/sh\n# FASTSECRETS-TEST-KEYS-BUILD\n' >"$W/tk-bin"; chmod 755 "$W/tk-bin"
pkg_refused "a binary built with the test feature" "built with the feature insecure-test-keys-never-ship" "$T" "$W/tk-bin"
echo "install-local: ran package.sh with a test-feature binary: refused"
if [ "$(uname -s)" = Darwin ]; then
  # A made-up helper: a copy of /usr/bin/true, which is signed. package.sh checks the
  # signature and the marker, not what the program does.
  cp /usr/bin/true "$W/helper"; chmod 755 "$W/helper"
  cp "$W/helper" "$W/helper-tk"; printf 'FASTSECRETS-CHIP-TEST-KEYS-BUILD' >>"$W/helper-tk"
  cp "$W/helper" "$W/helper-unsigned"; codesign --remove-signature "$W/helper-unsigned"
  codesign -v "$W/helper" 2>/dev/null && ! codesign -v "$W/helper-unsigned" 2>/dev/null || bad "test setup: the signed and unsigned stand-in helpers"
  pkg_refused "a test-keys chip helper" "test-keys build of the chip helper" "$T" "$BINARY" "$W/helper-tk"
  pkg_refused "an unsigned chip helper" "is not signed" "$T" "$BINARY" "$W/helper-unsigned"
  pkg_refused "a chip helper for Linux" "target x86_64-unknown-linux-musl takes none" x86_64-unknown-linux-musl "$BINARY" "$W/helper"
  echo "install-local: ran package.sh with a test-keys, an unsigned and a Linux chip helper: refused"
  # With a helper: it lands in the version folder, mode 755, byte for byte; and nothing else
  # in the tarball changes.
  "$R/scripts/package.sh" "$T" "$BINARY" "$W/rel-chip" "$W/helper" >/dev/null 2>"$W/pkg.err" && ok || bad "package.sh with a helper: $(cat "$W/pkg.err")"
  sums "$W/rel-chip"
  inst "$W/rel-chip" "$W/chip" 2>"$W/chip.err" && ok || bad "install with a helper: $(tail -1 "$W/chip.err")"
  h="$W/chip/libexec/fastsecrets/$VER/_fastsecrets-chip"
  cmp -s "$h" "$W/helper" && ok || bad "the installed helper is not the packed one"
  [ "$(ls -l "$h" | cut -c1-10)" = "-rwxr-xr-x" ] && ok || bad "the installed helper's mode: $(ls -l "$h" | cut -c1-10)"
  without="$(tar -tzf "$W/rel/fastsecrets-$T.tar.gz" | sort)"
  with="$(tar -tzf "$W/rel-chip/fastsecrets-$T.tar.gz" | sort)"
  [ "$(printf '%s\n%s\n' "$without" "fastsecrets-$T/libexec/fastsecrets/$VER/_fastsecrets-chip" | sort)" = "$with" ] \
    && ok || bad "the tarball with a helper differs by more than the helper: $(printf '%s\n' "$with" | tr '\n' ' ')"
  echo "install-local: ran package.sh and install.sh with a chip helper: installed, mode 755"
else
  SKIPS="$SKIPS chip-helper-packaging(a Mac only)"
fi

# scripts/check-package.sh on a fresh package for a Linux target (on another machine its run
# checks skip and its file checks run). Then the same files with a ._README.md member added
# (AppleDouble, what macOS tar adds for a file with extended attributes): refused, on a Mac
# too, where tar's own listings can hide such a member.
LT=x86_64-unknown-linux-musl
"$R/scripts/package.sh" "$LT" "$BINARY" "$W/rel-linux" >/dev/null 2>"$W/pkg.err" || bad "package.sh for $LT: $(cat "$W/pkg.err")"
"$R/scripts/check-package.sh" "$W/rel-linux/fastsecrets-$LT.tar.gz" "$LT" >"$W/chk.out" 2>&1 && ok || bad "check-package.sh refused a fresh package: $(cat "$W/chk.out")"
grep -q -F "ok: exactly the" "$W/chk.out" && ok || bad "check-package.sh did not check the members: $(cat "$W/chk.out")"
x="$W/repack"; rm -rf "$x"; mkdir -p "$x" "$W/rel-appledouble"
tar -xzf "$W/rel-linux/fastsecrets-$LT.tar.gz" -C "$x"
printf 'stand-in AppleDouble data\n' >"$x/fastsecrets-$LT/._README.md"
(cd "$x" && COPYFILE_DISABLE=1 tar -czf "$W/rel-appledouble/fastsecrets-$LT.tar.gz" "fastsecrets-$LT"); rm -rf "$x"
if "$R/scripts/check-package.sh" "$W/rel-appledouble/fastsecrets-$LT.tar.gz" "$LT" >"$W/chk.out" 2>&1; then bad "check-package.sh passed a tarball with a ._ member"; else ok; fi
grep -q -F "the tarball holds what package.sh does not put in: fastsecrets-$LT/._README.md" "$W/chk.out" \
  && ok || bad "check-package.sh, a ._ member: another reason: $(cat "$W/chk.out")"
echo "install-local: ran check-package.sh on a fresh $LT package, and on it with a ._README.md member"
if [ "$(uname -s)" = Darwin ]; then
  # package.sh on a Mac, from a copy of its files that carry an extended attribute (a
  # made-up name): its tarball holds no ._ member (COPYFILE_DISABLE), so the check passes.
  K="$W/xattr-checkout"; mkdir -p "$K/scripts" "$K/libexec/fastsecrets"
  cp "$R/scripts/package.sh" "$R/scripts/check-package.sh" "$K/scripts/"
  cp "$R"/libexec/fastsecrets/* "$K/libexec/fastsecrets/"
  cp "$R/LICENSE-APACHE" "$R/NOTICE" "$R/README.md" "$K/"
  xattr -w org.example.fastsecrets-test dummy "$K/README.md" && xattr -w org.example.fastsecrets-test dummy "$K/libexec/fastsecrets/VERSION" \
    && [ "$(xattr -p org.example.fastsecrets-test "$K/README.md")" = dummy ] || bad "test setup: the extended attribute was not set"
  "$K/scripts/package.sh" "$LT" "$BINARY" "$W/rel-xattr" >/dev/null 2>"$W/pkg.err" || bad "package.sh from files with an extended attribute: $(cat "$W/pkg.err")"
  "$K/scripts/check-package.sh" "$W/rel-xattr/fastsecrets-$LT.tar.gz" "$LT" >"$W/chk.out" 2>&1 \
    && ok || bad "check-package.sh refused a package of files with an extended attribute: $(cat "$W/chk.out")"
  echo "install-local: ran package.sh and check-package.sh on files with an extended attribute"
else
  SKIPS="$SKIPS package-xattr(a Mac only)"
fi

# A release-candidate name (a dash and letters): installed over another version, then replaced.
Q="$W/rc"
inst "$W/rel-0.0.2" "$Q" 2>/dev/null && inst "$W/rel-0.0.5-rc.1" "$Q" 2>"$W/rc.err" && ok || bad "rc: install of 0.0.5-rc.1: $(tail -1 "$W/rc.err")"
[ "$(folders "$Q")" = "0.0.2 0.0.5-rc.1 " ] && ok || bad "rc: folders: $(folders "$Q")"
inst "$W/rel" "$Q" 2>"$W/rc.err" && ok || bad "rc: install of $VER over 0.0.5-rc.1: $(tail -1 "$W/rc.err")"
[ "$(folders "$Q")" = "0.0.5-rc.1 $VER " ] && ok || bad "rc: after $VER, folders: $(folders "$Q")"
echo "install-local: ran a release candidate 0.0.5-rc.1 over 0.0.2, then $VER: folders now $(folders "$Q")"

# Two installs at once: a stand-in mv does our binary's rename, then plays another installer
# that switches to 0.0.3 at once. Ours must not exit 0, and no folder in play may go.
REAL_MV="$(command -v mv)"; mkdir -p "$W/race"
cat >"$W/race/mv" <<X
#!/bin/sh
"$REAL_MV" "\$@" || exit \$?
for a in "\$@"; do last="\$a"; done
if [ "\$last" = "$W/both/bin/fastsecrets" ] && [ ! -e "$W/race.done" ]; then
  : >"$W/race.done"
  printf '#!/bin/sh\\necho "fastsecrets 0.0.3"\\n' >"$W/both/bin/other" && chmod 755 "$W/both/bin/other"
  "$REAL_MV" -f "$W/both/bin/other" "$W/both/bin/fastsecrets"
  mkdir -p "$W/race-x" && tar -xzf "$W/rel-0.0.3/fastsecrets-$T.tar.gz" -C "$W/race-x"
  "$REAL_MV" "$W/race-x/fastsecrets-$T/libexec/fastsecrets/0.0.3" "$W/both/libexec/fastsecrets/0.0.3"
fi
X
chmod 755 "$W/race/mv"
inst "$W/rel-0.0.1" "$W/both" 2>/dev/null && inst "$W/rel-0.0.2" "$W/both" 2>/dev/null || bad "race: test setup"
if "${E[@]}" PATH="$W/decoys:$W/race:$W/stubs:/usr/bin:/bin" FASTSECRETS_BASE_URL="file://$W/rel" "$SH" "$R/install.sh" --prefix "$W/both" 2>"$W/race.err"; then
  bad "race: an install whose binary was replaced by another install exited 0"
else ok; fi
[ -e "$W/race.done" ] && ok || bad "race: the stand-in mv did not run"
grep -q "another install or update ran in this prefix at the same time; run the install again" "$W/race.err" && ok || bad "race: another reason: $(tail -1 "$W/race.err")"
[ "$(folders "$W/both")" = "0.0.2 0.0.3 $VER " ] && ok || bad "race: folders: $(folders "$W/both")"
echo "install-local: ran two installs at once ($VER, then 0.0.3 right after our switch): exit nonzero, folders now $(folders "$W/both")"

# A temp folder where no program may run (/tmp mounted noexec, which needs root to make): a
# stand-in tar does the real unpack, then takes the execute bits off the unpacked binary, so
# it cannot be asked its version there. install.sh asks a copy next to <prefix>/bin instead.
REAL_TAR="$(command -v tar)"; mkdir -p "$W/noexec"
cat >"$W/noexec/tar" <<X
#!/bin/sh
"$REAL_TAR" "\$@" || exit \$?
d=""; prev=""
for a in "\$@"; do [ "\$prev" = -C ] && d="\$a"; prev="\$a"; done
if [ -n "\$d" ]; then for b in "\$d"/fastsecrets-*/bin/fastsecrets; do [ -f "\$b" ] && chmod a-x "\$b" && : >"$W/noexec.ran"; done; fi
X
chmod 755 "$W/noexec/tar"
ninst() { "${E[@]}" PATH="$W/decoys:$W/noexec:$W/stubs:/usr/bin:/bin" FASTSECRETS_BASE_URL="file://$1" "$SH" "$R/install.sh" --prefix "$2"; }
asks() { find "$1/bin" -name 'fastsecrets.ask.*' 2>/dev/null; }
X1="$W/nx"; X2="$W/nx-ref"
inst "$W/rel-0.0.2" "$X1" 2>/dev/null && inst "$W/rel-0.0.2" "$X2" 2>/dev/null || bad "noexec: test setup"
ninst "$W/rel" "$X1" 2>"$W/nx.err" && ok || bad "noexec: a matching release was refused: $(tail -1 "$W/nx.err")"
inst "$W/rel" "$X2" 2>/dev/null || bad "noexec: test setup: the same install without the stand-in"
[ -e "$W/noexec.ran" ] && ok || bad "noexec: the stand-in tar did not run"
[ "$("${E[@]}" "$X1/bin/fastsecrets" version 2>/dev/null)" = "fastsecrets $VER" ] && ok || bad "noexec: the installed binary does not answer"
[ "$(folders "$X1")" = "$(folders "$X2")" ] && ok || bad "noexec: folders $(folders "$X1"), without the stand-in $(folders "$X2")"
[ -z "$(asks "$X1")" ] && ok || bad "noexec: a copy was left: $(asks "$X1")"
# The mismatched release through the same stand-in: still refused before anything is written.
rm -f "$W/noexec.ran"; before="$(snap "$X1")"
if ninst "$W/rel-mismatch" "$X1" 2>"$W/nx.err"; then bad "noexec: a binary of another version than its folder was installed"; else ok; fi
[ -e "$W/noexec.ran" ] && ok || bad "noexec: the stand-in tar did not run for the mismatch"
grep -q "reports version '9.9.9' but its helper folder is 0.0.4; nothing installed" "$W/nx.err" && ok || bad "noexec: mismatch: another reason: $(tail -1 "$W/nx.err")"
[ ! -e "$X1/libexec/fastsecrets/0.0.4" ] && ok || bad "noexec: mismatch: folder 0.0.4 was written"
[ "$before" = "$(snap "$X1")" ] && ok || bad "noexec: mismatch: the prefix changed"
[ -z "$(asks "$X1")" ] && ok || bad "noexec: mismatch: a copy was left: $(asks "$X1")"
echo "install-local: ran a temp folder with no execute (stand-in tar): $VER installed, folders $(folders "$X1"); 9.9.9 in 0.0.4 refused, prefix unchanged"

# ---- asking a binary 'version': the installer's 10-second limit ---------------------------
# A stand-in that hangs sleeps 60 seconds: the installer's watchdog must end it after 10, so
# a watchdog that does not fire shows in the time taken (bound: 40 seconds).
# standin_rel OUTDIR VERSION KIND: a release of VERSION (as mkrel) whose binary is a stand-in
# that logs each start to $W/starts, then: selfkill, kills itself (exit 137 at once) when
# asked 'version'; hanginprefix, answers in the installer's temp folder, hangs anywhere else.
standin_rel() {
  local x="$W/repack"
  mkrel "$1" "$2"
  rm -rf "$x"; mkdir -p "$x"
  tar -xzf "$1/fastsecrets-$T.tar.gz" -C "$x"
  { printf '#!/bin/sh\nprintf "%%s\\n" "$0" >>"%s/starts"\n' "$W"
    case "$3" in
      selfkill) printf '[ "$1" = version ] && kill -9 $$\nexit 1\n' ;;
      hanginprefix) printf 'case "$0" in */fastsecrets-install.*) echo "fastsecrets %s"; exit 0 ;; esac\nexec sleep 60\n' "$2" ;;
    esac; } >"$x/fastsecrets-$T/bin/fastsecrets"
  (cd "$x" && tar -czf "$1/fastsecrets-$T.tar.gz" "fastsecrets-$T")
  sums "$1"; rm -rf "$x"
}
# (f) and (g) need the installer to ask the installed binary, which it never does as root.
if [ "$(id -u)" = 0 ]; then
  SKIPS="$SKIPS (f)(g)version-ask-time-outs(root never asks the installed binary)"
else
# (f) The installed binary (the version in use until now) does not answer in time: the
# install goes on and exits 0, and no folder is removed, not even a never-used leftover:
# which version is in use is not known.
H="$W/hung-old"
inst "$W/rel-0.0.1" "$H" 2>/dev/null || bad "(f) test setup: install of 0.0.1"
leftover "$H" 0.0.3
printf '#!/bin/sh\nexec sleep 60\n' >"$H/bin/fastsecrets"
t0=$SECONDS
inst "$W/rel-0.0.2" "$H" 2>"$W/f.err" && ok || bad "(f) install over a binary that hangs: $(tail -1 "$W/f.err")"
dt=$((SECONDS - t0))
[ "$dt" -lt 40 ] && ok || bad "(f) took $dt seconds: the time limit did not end the old binary"
[ "$(folders "$H")" = "0.0.1 0.0.2 0.0.3 " ] && ok || bad "(f) a folder was removed after a time-out: $(folders "$H")"
grep -q -F "the old helper folders in $H/libexec/fastsecrets are kept: $H/bin/fastsecrets did not answer 'version' within 10 seconds" "$W/f.err" \
  && ok || bad "(f) the kept folders were not reported: $(cat "$W/f.err")"
grep -q -F "removed the old helper scripts" "$W/f.err" && bad "(f) a removal was reported: $(cat "$W/f.err")" || ok
echo "install-local: ran (f) an installed binary that hangs: exit 0 in $dt seconds, folders now $(folders "$H")"
# (g) The new binary answers in the temp folder but not in time once in place: no folder is
# removed, and the installer stops with its own message, without asking it a third time.
standin_rel "$W/rel-hangs" 0.0.2 hanginprefix
H="$W/hung-new"
inst "$W/rel-0.0.1" "$H" 2>/dev/null || bad "(g) test setup: install of 0.0.1"
leftover "$H" 0.0.3
t0=$SECONDS
if inst "$W/rel-hangs" "$H" 2>"$W/g.err"; then bad "(g) an install whose new binary hangs exited 0"; else ok; fi
dt=$((SECONDS - t0))
[ "$dt" -lt 40 ] && ok || bad "(g) took $dt seconds: the time limit did not end the new binary"
grep -q -F "the new binary is in place but did not answer 'version' within 10 seconds; run the install again" "$W/g.err" \
  && ok || bad "(g) another reason: $(tail -1 "$W/g.err")"
grep -q -F "the old helper folders in $H/libexec/fastsecrets are kept: $H/bin/fastsecrets did not answer 'version' within 10 seconds" "$W/g.err" \
  && ok || bad "(g) the kept folders were not reported: $(cat "$W/g.err")"
[ "$(folders "$H")" = "0.0.1 0.0.2 0.0.3 " ] && ok || bad "(g) a folder was removed after a time-out: $(folders "$H")"
echo "install-local: ran (g) a new binary that hangs once in place: exit nonzero in $dt seconds, folders now $(folders "$H")"
fi
# (h) The release's binary is killed by something else (exit 137 at once): that is "did not
# run", not a time-out, so the installer also asks a copy next to the prefix, then refuses.
standin_rel "$W/rel-selfkill" 0.0.2 selfkill
: >"$W/starts"
if inst "$W/rel-selfkill" "$W/selfkill" 2>"$W/h.err"; then bad "(h) a binary that does not run was installed"; else ok; fi
grep -q -F "reports version 'none, it did not run' but its helper folder is 0.0.2; nothing installed" "$W/h.err" \
  && ok || bad "(h) another reason: $(tail -1 "$W/h.err")"
n="$(grep -c . "$W/starts")"
[ "$n" = 2 ] && ok || bad "(h) the binary started $n times, wanted twice (in the temp folder, then the copy)"
[ -z "$(asks "$W/selfkill")" ] && ok || bad "(h) a copy was left: $(asks "$W/selfkill")"
echo "install-local: ran (h) a binary killed by something else when asked 'version': $n starts"

# An old-layout tarball (up to 0.6.x) installs flat, exactly as the installer of 0.6.0 does.
mkrel "$W/rel-flat" flat
inst "$W/rel-flat" "$W/flat" 2>"$W/flat.err" && ok || bad "an old-layout install failed: $(tail -1 "$W/flat.err")"
[ -f "$W/flat/libexec/fastsecrets/VERSION" ] && [ -x "$W/flat/libexec/fastsecrets/fastsecrets-init" ] && [ -z "$(folders "$W/flat")" ] \
  && ok || bad "an old-layout tarball did not install flat"
# Listing with mode and hash: the same from this installer and from v0.6.0's own.
tree() { (cd "$1" && find . -type f | sort | while read -r f; do printf '%s %s %s\n' "$(ls -l "$f" | cut -c1-10)" "$f" "$(sha "$f" | cut -d' ' -f1)"; done); }
if git -C "$R" cat-file -e v0.6.0:install.sh 2>/dev/null; then
  git -C "$R" show v0.6.0:install.sh >"$W/install-0.6.0.sh"
  inst "$W/rel-flat" "$W/flat-0.6.0" "$W/install-0.6.0.sh" 2>/dev/null && ok || bad "v0.6.0's install.sh failed on the old-layout tarball"
  [ "$(tree "$W/flat")" = "$(tree "$W/flat-0.6.0")" ] && ok || bad "the old layout installs differently from v0.6.0's installer"
else
  no_tag "the old-layout comparison with v0.6.0's installer"
fi

# ---- the updater of 0.6.0, unchanged, into this layout --------------------------------
# Its network calls go to a stand-in curl: the latest release is this build's version, the
# release's install.sh is this checkout's, and file:// (install.sh's own downloads from
# FASTSECRETS_BASE_URL) goes to the real curl. Staging: the copy of 0.6.0 says it is 0.5.9 in
# its VERSION file, because this build is 0.6.0 itself; the script is the tag's, byte for byte.
REAL_CURL="$(command -v curl)"
mkdir -p "$W/net"
cat >"$W/net/curl" <<X
#!/bin/sh
echo "curl \$*" >>"$W/net.log"
for a in "\$@"; do case "\$a" in file://*) exec "$REAL_CURL" "\$@" ;; esac; done
out=""; url=""
while [ \$# -gt 0 ]; do case "\$1" in -o) out="\$2"; shift ;; https://*) url="\$1" ;; esac; shift; done
case "\$url" in
  https://github.com/abe238/fastsecrets/releases/latest) printf 'https://github.com/abe238/fastsecrets/releases/tag/v%s' "$VER"; exit 0 ;;
  https://raw.githubusercontent.com/abe238/fastsecrets/v$VER/install.sh) cp "$R/install.sh" "\$out"; exit 0 ;;
esac
exit 22
X
cat >"$W/net/cargo" <<X
#!/bin/sh
echo "cargo \$*" >>"$W/net.log"
root=""; while [ \$# -gt 0 ]; do case "\$1" in --root) root="\$2"; shift ;; esac; shift; done
cp "$BINARY" "\$root/bin/fastsecrets.new" && mv -f "\$root/bin/fastsecrets.new" "\$root/bin/fastsecrets"
X
chmod +x "$W/net"/*
N=("${E[@]}" PATH="$W/decoys:$W/net:$W/stubs:/usr/bin:/bin" FASTSECRETS_BASE_URL="file://$W/rel")
# old06 PREFIX: a flat install of the v0.6.0 helpers and a stand-in for its binary.
old06() {
  local f
  mkdir -p "$1/bin" "$1/libexec/fastsecrets"
  for f in $(git -C "$R" ls-tree --name-only v0.6.0 libexec/fastsecrets/); do
    git -C "$R" show "v0.6.0:$f" >"$1/$f"; chmod 755 "$1/$f"
  done
  chmod 644 "$1/libexec/fastsecrets/VERSION" "$1/libexec/fastsecrets/_fastsecrets-lib"
  git -C "$R" show v0.6.0:libexec/fastsecrets/fastsecrets-update | cmp -s - "$1/libexec/fastsecrets/fastsecrets-update" \
    || bad "test setup: the 0.6.0 updater is not the tag's"
  printf '0.5.9\n' >"$1/libexec/fastsecrets/VERSION"
  printf '#!/bin/sh\necho "fastsecrets 0.5.9"\n' >"$1/bin/fastsecrets"; chmod 755 "$1/bin/fastsecrets"
}
if git -C "$R" cat-file -e v0.6.0:libexec/fastsecrets/fastsecrets-update 2>/dev/null; then
  # The tarball kind: the updater runs that release's install.sh --prefix P --version vX.
  U="$W/u06"; old06 "$U"; before="$(flatsums "$U")"
  "${N[@]}" "$U/libexec/fastsecrets/fastsecrets-update" >"$W/u06.out" 2>&1 && ok || bad "0.6.0 updater, tarball: $(tail -2 "$W/u06.out")"
  grep -q "upgrading 0.5.9 -> $VER (tarball install at $U)" "$W/u06.out" && ok || bad "0.6.0 updater, tarball: $(head -2 "$W/u06.out")"
  grep -q "fastsecrets is now $VER" "$W/u06.out" && ok || bad "0.6.0 updater, tarball: did not finish: $(tail -1 "$W/u06.out")"
  [ "$(folders "$U")" = "$VER " ] && ok || bad "0.6.0 updater, tarball: folders: $(folders "$U")"
  [ "$before" = "$(flatsums "$U")" ] && ok || bad "0.6.0 updater, tarball: a flat 0.x file changed"
  "${E[@]}" "$U/bin/fastsecrets" help 2>&1 | grep -q "^fastsecrets $VER - " && ok || bad "0.6.0 updater, tarball: the new binary does not run its helpers"
  # The cargo kind: cargo install (a stand-in that puts this build in bin/), then the new
  # binary's setup-libexec, which is real.
  U="$W/c06"; old06 "$U"; before="$(flatsums "$U")"
  printf '[v1]\n"fastsecrets 0.5.9 (registry+https://github.com/rust-lang/crates.io-index)" = ["fastsecrets"]\n' >"$U/.crates.toml"
  "${N[@]}" "$U/libexec/fastsecrets/fastsecrets-update" >"$W/c06.out" 2>&1 && ok || bad "0.6.0 updater, cargo: $(tail -2 "$W/c06.out")"
  grep -q "fastsecrets is now $VER" "$W/c06.out" && ok || bad "0.6.0 updater, cargo: did not finish: $(tail -1 "$W/c06.out")"
  [ "$(folders "$U")" = "$VER " ] && [ -x "$U/libexec/fastsecrets/$VER/fastsecrets-init" ] && ok || bad "0.6.0 updater, cargo: folders: $(folders "$U")"
  [ "$before" = "$(flatsums "$U")" ] && ok || bad "0.6.0 updater, cargo: a flat 0.x file changed"
else
  no_tag "the 0.6.0 updater legs (tarball and cargo)"
fi

# ---- this version's updater, from one folder-per-version install to the next ----------
U="$W/unew"; inst "$W/rel-0.0.2" "$U" 2>/dev/null || bad "test setup: install of 0.0.2"
"${N[@]}" "$U/libexec/fastsecrets/0.0.2/fastsecrets-update" >"$W/unew.out" 2>&1 && ok || bad "updater, tarball: $(tail -2 "$W/unew.out")"
grep -q "upgrading 0.0.2 -> $VER (tarball install at $U)" "$W/unew.out" && ok || bad "updater, tarball: the prefix: $(head -2 "$W/unew.out")"
[ "$(folders "$U")" = "0.0.2 $VER " ] && ok || bad "updater, tarball: folders: $(folders "$U")"

[ ! -s "$W/decoys.log" ] && ok || bad "stock age was run: $(head -3 "$W/decoys.log" | tr '\n' ';')"
[ -z "$SKIPS" ] || echo "install-local: SKIPPED (not run here, see the test):$SKIPS" >&2
echo "install-local: $PASS passed, $FAIL failed ($SH, $T)"
[ "$FAIL" = 0 ]
