#!/bin/sh
# fastsecrets installer.
#
#   curl -fsSL https://raw.githubusercontent.com/abe238/fastsecrets/main/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --prefix /opt/fastsecrets --version v0.4.0
#
# Downloads the release tarball for this OS and CPU from GitHub Releases, checks its
# sha256 against the release's SHA256SUMS, and installs bin/fastsecrets and
# libexec/fastsecrets/ under the prefix (default ~/.local). Never uses sudo: pick a prefix
# you can write to. POSIX sh.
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
trap 'rm -rf "$tmp"' EXIT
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

# ---- install ----
mkdir -p "$prefix/bin" "$prefix/libexec/fastsecrets" || die "cannot create $prefix/bin and $prefix/libexec (pick a --prefix you can write to)"
# Each file goes to a temp name next to its target, then is renamed into place: a
# running fastsecrets is never rewritten under it.
put() {
  # shellcheck disable=SC2015
  cp "$1" "$2.new.$$" && chmod "$3" "$2.new.$$" && mv -f "$2.new.$$" "$2" || die "cannot write $2"
}
for f in "$src"/libexec/fastsecrets/*; do
  n="$(basename "$f")"
  case "$n" in VERSION|_fastsecrets-lib) m=644 ;; *) m=755 ;; esac
  put "$f" "$prefix/libexec/fastsecrets/$n" "$m"
done
put "$src/bin/fastsecrets" "$prefix/bin/fastsecrets" 755
say "installed $("$prefix/bin/fastsecrets" version) to $prefix/bin/fastsecrets"

# ---- next steps ----
case ":$PATH:" in
  *":$prefix/bin:"*) ;;
  *) say "$prefix/bin is not on your PATH; add it, for example:"
     say "  echo 'export PATH=\"$prefix/bin:\$PATH\"' >> ~/.profile" ;;
esac
if command -v age >/dev/null 2>&1 || [ -x /opt/homebrew/bin/age ] || [ -x /usr/local/bin/age ]; then
  :
else
  say "age is not installed. fastsecrets get and run work without it; init, set and"
  say "every other command that writes need age 1.3 or newer (https://age-encryption.org):"
  case "$os" in
    Darwin) say "  brew install age age-plugin-se    (age-plugin-se: Secure Enclave keys)" ;;
    *) say "  your distribution's age package if it is 1.3 or newer, else a static binary from"
       say "  https://github.com/FiloSottile/age/releases" ;;
  esac
fi
command -v git >/dev/null 2>&1 || say "git is not installed; the store is a git repository, so install git too"
say "next: fastsecrets init     (then: fastsecrets set NAME; fastsecrets run NAME -- COMMAND)"
}

main "$@"
