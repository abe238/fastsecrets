#!/bin/sh
# fastsecrets installer.
#
#   curl -fsSL https://raw.githubusercontent.com/abe238/fastsecrets/main/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --prefix /opt/fastsecrets --version v0.4.0
#
# Downloads the release tarball for this OS and CPU from GitHub Releases, checks its
# sha256 against the release's SHA256SUMS, and installs bin/fastsecrets and
# libexec/fastsecrets/<version>/ under the prefix (default ~/.local); a release up to
# 0.6.x installs its helpers flat in libexec/fastsecrets/, as it always did. Never uses
# sudo: pick a prefix you can write to. POSIX sh.
#
# Environment (for testing a release before it is public):
#   FASTSECRETS_BASE_URL  where the release assets live (default: the GitHub release URL,
#                         https://github.com/abe238/fastsecrets/releases/latest/download
#                         or .../download/<version>); file:// works.
set -eu

# Everything runs from main, called on the last line: a download cut short by
# `curl | sh` defines a partial function and runs nothing.
main() {
REPO="abe238/fastsecrets"
prefix="${HOME:?HOME is not set}/.local"
version="latest"

die() { echo "fastsecrets install: $*" >&2; exit 1; }
say() { echo "fastsecrets install: $*" >&2; }

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) [ $# -ge 2 ] || die "--prefix needs a folder"; prefix="$2"; shift 2 ;;
    --prefix=*) prefix="${1#--prefix=}"; shift ;;
    --version) [ $# -ge 2 ] || die "--version needs a tag such as v0.4.0"; version="$2"; shift 2 ;;
    --version=*) version="${1#--version=}"; shift ;;
    -h|--help)
      echo "usage: install.sh [--prefix DIR] [--version vX.Y.Z]   (default prefix: ~/.local)"
      exit 0 ;;
    *) die "unknown argument: $1 (try --help)" ;;
  esac
done
[ "$(id -u)" != 0 ] || say "running as root: installing for root only (no sudo is used or needed)"

# ---- which build ----
os="$(uname -s)"; arch="$(uname -m)"
case "$os/$arch" in
  Darwin/arm64|Darwin/aarch64) target=aarch64-apple-darwin ;;
  Darwin/x86_64) target=x86_64-apple-darwin ;;
  Linux/x86_64|Linux/amd64) target=x86_64-unknown-linux-musl ;;
  Linux/aarch64|Linux/arm64) target=aarch64-unknown-linux-musl ;;
  *) die "no prebuilt release for $os $arch; build from source: cargo install fastsecrets, then fastsecrets setup-libexec" ;;
esac
asset="fastsecrets-$target.tar.gz"

if [ -n "${FASTSECRETS_BASE_URL:-}" ]; then
  base="${FASTSECRETS_BASE_URL%/}"
elif [ "$version" = latest ]; then
  base="https://github.com/$REPO/releases/latest/download"
else
  base="https://github.com/$REPO/releases/download/$version"
fi

# ---- tools ----
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto '=https,file' --tlsv1.2 -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  case "$base" in file://*) die "wget cannot read file:// URLs; install curl" ;; esac
  fetch() { wget -q -O "$2" "$1"; }
else
  die "needs curl or wget"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  die "needs sha256sum or shasum to check the download"
fi
command -v tar >/dev/null 2>&1 || die "needs tar"

# ---- download and check ----
tmp="$(mktemp -d "${TMPDIR:-/tmp}/fastsecrets-install.XXXXXX")" || die "cannot make a temp folder"
askf=""
trap 'rm -rf "$tmp"; [ -z "$askf" ] || rm -f "$askf"' EXIT
trap 'exit 130' INT TERM HUP
say "downloading $asset ($version)"
fetch "$base/$asset" "$tmp/$asset" || die "download failed: $base/$asset"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $base/SHA256SUMS"
want="$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1; exit }' "$tmp/SHA256SUMS")"
[ -n "$want" ] || die "SHA256SUMS has no line for $asset"
got="$(sha256 "$tmp/$asset")"
[ "$got" = "$want" ] || die "sha256 mismatch for $asset (expected $want, got $got); nothing installed"
say "sha256 ok"

mkdir -p "$tmp/x"
tar -xzf "$tmp/$asset" -C "$tmp/x" || die "cannot unpack $asset"
src="$tmp/x/fastsecrets-$target"
[ -f "$src/bin/fastsecrets" ] && [ -d "$src/libexec/fastsecrets" ] || die "$asset does not have the expected layout"

# A version folder: a real folder (not a link) whose name starts with a digit and that
# holds a regular file VERSION whose content (without trailing newlines) is exactly that
# name. The binary's setup-libexec uses the same test (src/handoff.rs).
is_version_dir() {
  [ -d "$1" ] && [ ! -L "$1" ] || return 1
  case "$(basename "$1")" in [0-9]*) ;; *) return 1 ;; esac
  [ -f "$1/VERSION" ] && [ ! -L "$1/VERSION" ] || return 1
  [ "$(cat "$1/VERSION" 2>/dev/null)" = "$(basename "$1")" ]
}

# Which layout: releases up to 0.6.x hold the helpers flat in libexec/fastsecrets/; from
# 1.0.0 on they sit in libexec/fastsecrets/<version>/ (plan D12). Both stay installable,
# so `install.sh --version v0.6.0` keeps working.
v=""
if [ ! -f "$src/libexec/fastsecrets/VERSION" ]; then
  for d in "$src"/libexec/fastsecrets/*; do
    is_version_dir "$d" || continue
    [ -z "$v" ] || die "$asset holds more than one version folder"
    v="$(basename "$d")"
  done
  [ -n "$v" ] || die "$asset does not have the expected layout"
  case "$v" in */*|*' '*) die "$asset has a version folder with a bad name: $v" ;; esac
fi

# ask_version FILE: the last word FILE prints for `version` when it is an executable file
# that exits 0 within 10 seconds and that word looks like a version (a digit first, no /);
# else nothing. `version` is answered by the binary alone: no store, key or helper, and it
# writes nothing. A file that does not answer in time (an old or foreign bin/fastsecrets
# that hangs) is killed and counts as "did not run"; the watchdog marks it in
# $tmp/ask.timedout before the kill, so the callers can tell a time-out (a binary killed
# by anything else is only "did not run"). Its output goes to a file, never to this
# command substitution's pipe, which a process it leaves behind would hold open.
# Every caller runs it in $(...) under set -e: it returns 0 on every path.
ask_version() {
  _a=""
  rm -f "$tmp/ask.out" "$tmp/ask.timedout"
  if [ -f "$1" ] && [ -x "$1" ]; then
    "$1" version </dev/null >"$tmp/ask.out" 2>/dev/null &
    _p=$!
    # The watchdog. It is killed as soon as the answer is in, so the fast path waits for
    # nothing; its sleep is left to end alone (10 seconds at most, holding no pipe). touch,
    # not `: >`: a failed redirection on `:` ends the shell, and so would skip the kill.
    (sleep 10; touch "$tmp/ask.timedout" || :; kill -9 "$_p") </dev/null >/dev/null 2>&1 &
    _k=$!
    _rc=0; wait "$_p" 2>/dev/null || _rc=$?
    kill "$_k" 2>/dev/null || :
    if [ "$_rc" -eq 0 ]; then
      _o="$(cat "$tmp/ask.out" 2>/dev/null)" || _o=""
      set -f
      for _w in $_o; do _a="$_w"; done
      set +f
    fi
  fi
  case "$_a" in [0-9]*) ;; *) _a="" ;; esac
  case "$_a" in */*) _a="" ;; esac
  printf '%s' "$_a"
}

# The binary must be the version of its helper folder: it runs only that folder, so any
# other version would leave every helper command broken. Checked before anything is written.
if [ -n "$v" ]; then
  got="$(ask_version "$src/bin/fastsecrets")"
  # Not after a time-out: the binary did start in the temp folder (where no program may
  # run, it fails at once), so a copy would only wait 10 seconds more.
  if [ -z "$got" ] && [ ! -e "$tmp/ask.timedout" ]; then
    # A temp folder that allows no programs to run (/tmp mounted noexec): ask a copy placed
    # next to where the binary goes. The copy never has the binary's final name, so nothing
    # running is touched; it is removed on every path (and by the EXIT trap). On a refusal
    # the only thing this can leave behind is an empty bin folder in a fresh prefix.
    mkdir -p "$prefix/bin" || die "cannot create $prefix/bin and $prefix/libexec/fastsecrets/$v (pick a --prefix you can write to)"
    askf="$prefix/bin/fastsecrets.ask.$$"
    if cp "$src/bin/fastsecrets" "$askf" && chmod 755 "$askf"; then got="$(ask_version "$askf")"; fi
    rm -f "$askf"; askf=""
  fi
  why="none, it did not run"
  [ ! -e "$tmp/ask.timedout" ] || why="none, it did not answer within 10 seconds"
  [ "$got" = "$v" ] || die "the binary in $asset reports version '${got:-$why}' but its helper folder is $v; nothing installed"
fi

# ---- install ----
# Each file goes to a temp name next to its target, then is renamed into place: a
# running fastsecrets is never rewritten under it.
put() {
  # shellcheck disable=SC2015
  cp "$1" "$2.new.$$" && chmod "$3" "$2.new.$$" && mv -f "$2.new.$$" "$2" || die "cannot write $2"
}
if [ -z "$v" ]; then
  # The old layout, exactly as the installer of 0.6.0 did it.
  mkdir -p "$prefix/bin" "$prefix/libexec/fastsecrets" || die "cannot create $prefix/bin and $prefix/libexec (pick a --prefix you can write to)"
  for f in "$src"/libexec/fastsecrets/*; do
    n="$(basename "$f")"
    case "$n" in VERSION|_fastsecrets-lib) m=644 ;; *) m=755 ;; esac
    put "$f" "$prefix/libexec/fastsecrets/$n" "$m"
  done
  put "$src/bin/fastsecrets" "$prefix/bin/fastsecrets" 755
else
  lib="$prefix/libexec/fastsecrets"
  mkdir -p "$prefix/bin" "$lib/$v" || die "cannot create $prefix/bin and $lib/$v (pick a --prefix you can write to)"
  # The new version's helpers first, in their own folder: the binary in use runs only its
  # own version's folder, so nothing it can call changes here.
  for f in "$src/libexec/fastsecrets/$v"/*; do
    n="$(basename "$f")"
    case "$n" in VERSION|_fastsecrets-lib) m=644 ;; *) m=755 ;; esac
    put "$f" "$lib/$v/$n" "$m"
  done
  # The version in use until now is the one the installed binary reports, asked before the
  # switch. A folder left by an install that stopped before its switch was never in use,
  # whatever its age, so the installer asks the binary and compares no file times.
  # No binary, one that does not run, or odd output: none is in use.
  # As root the file already at bin/fastsecrets is not run: in a prefix another user can
  # write to it is that user's file. None counts as in use then.
  # A binary that did not answer in time (old_to, now_to) may still be a version in use, so
  # after a time-out no folder is removed.
  old=""; old_to=""
  if [ "$(id -u)" != 0 ]; then
    old="$(ask_version "$prefix/bin/fastsecrets")"
    [ ! -e "$tmp/ask.timedout" ] || old_to=1
  fi
  # The switch: before this rename the old binary still runs its own helpers, after it the
  # new binary runs the new folder. An install that stops before it leaves the old one working.
  put "$src/bin/fastsecrets" "$prefix/bin/fastsecrets" 755
  # Asked again: if another install switched the binary after ours, its folder stays too.
  now=""; now_to=""
  if [ "$(id -u)" != 0 ]; then
    now="$(ask_version "$prefix/bin/fastsecrets")"
    [ ! -e "$tmp/ask.timedout" ] || now_to=1
  fi
  # Keep the new folder, the folder of the version in use until now, and the one in use now,
  # so a command of that version that is still running, an open edit for example, finishes
  # with its own helpers. Remove the other version folders. Nothing else is ever removed: no
  # flat 0.x file (a 0.x binary's version has no folder here), no folder that fails
  # is_version_dir. If libexec/fastsecrets is itself a link, the folders it leads to are
  # treated the same way: it is this prefix's versions folder.
  if [ -n "$old_to$now_to" ]; then
    say "the old helper folders in $lib are kept: $prefix/bin/fastsecrets did not answer 'version' within 10 seconds, so which version is in use is not known"
  else
    for d in "$lib"/*; do
      is_version_dir "$d" || continue
      n="$(basename "$d")"
      [ "$n" != "$v" ] && [ "$n" != "${old:-/}" ] && [ "$n" != "${now:-/}" ] || continue
      # Not an install failure: the new version is in place and works. An old folder left
      # behind costs disk space, nothing else.
      if rm -rf "$d"; then say "removed the old helper scripts in $d"; else say "could not remove $d"; fi
    done
  fi
  # Not asked again after a time-out: it would only wait 10 seconds more.
  [ -z "$now_to" ] || die "the new binary is in place but did not answer 'version' within 10 seconds; run the install again"
  # Two installs in the same prefix at once can each remove the other's folder. Exit 0 must
  # mean this version is in place and is what the binary runs.
  if [ ! -f "$lib/$v/VERSION" ] || [ -L "$lib/$v/VERSION" ] || [ "$(ask_version "$prefix/bin/fastsecrets")" != "$v" ]; then
    die "another install or update ran in this prefix at the same time; run the install again"
  fi
fi
# With the same time limit: in the 0.x layout this is the only run of the new binary.
got="$(ask_version "$prefix/bin/fastsecrets")"
say "installed fastsecrets ${got:-(it did not answer 'version')} to $prefix/bin/fastsecrets"

# ---- next steps ----
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) say "$prefix/bin is not on your PATH; add it, for example:"
     say "  echo 'export PATH=\"$prefix/bin:\$PATH\"' >> ~/.profile" ;;
esac
command -v git >/dev/null 2>&1 || say "git is not installed; the store is a git repository, so install git too"
say "next: fastsecrets init     (then: fastsecrets set NAME; fastsecrets run NAME -- COMMAND)"
}

main "$@"
