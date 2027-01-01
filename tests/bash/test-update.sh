#!/bin/bash
# fastsecrets update: finds the latest release, upgrades the way this copy was installed
# (Homebrew, cargo or the tarball), does nothing when current, and --check changes nothing.
# curl, cargo, brew and the binary are stubs: nothing here reaches the network.
. "$(dirname "$0")/lib.sh"

SRC="$(cd "$TESTS/../../libexec/fastsecrets" && pwd)"
STUB="$T/stub"; mkdir -p "$STUB"
LOG="$T/calls.log"; : >"$LOG"
export LOG

# A copy of fastsecrets at version 0.5.0 under PREFIX, in the 1.0.0 layout: the helpers in
# libexec/fastsecrets/0.5.0/ (plan D12). Its binary reports the version written to
# libexec/fastsecrets/0.5.0/VERSION, so an "install" is writing a new version there (V below).
mk_copy() {
  mkdir -p "$1/bin" "$1/libexec/fastsecrets/0.5.0"
  cp "$SRC"/* "$1/libexec/fastsecrets/0.5.0/"
  printf '0.5.0\n' >"$1/libexec/fastsecrets/0.5.0/VERSION"
  cat >"$1/bin/fastsecrets" <<'X'
#!/bin/sh
self="$(readlink "$0" || echo "$0")"   # Homebrew links bin/ into the Cellar
d="$(cd "$(dirname "$self")/.." && pwd -P)"
case "$1" in
  version) echo "fastsecrets $(cat "$d/libexec/fastsecrets/0.5.0/VERSION")" ;;
  setup-libexec) echo "setup-libexec $d" >>"$LOG" ;;
esac
X
  chmod +x "$1/bin/fastsecrets"
}
# The version file of the copy under PREFIX.
V() { printf '%s' "$1/libexec/fastsecrets/0.5.0/VERSION"; }

# curl: -I asks where releases/latest points; -o FILE URL downloads install.sh.
cat >"$STUB/curl" <<'X'
#!/bin/sh
echo "curl $*" >>"$LOG"
[ -n "${FAKE_OFFLINE:-}" ] && exit 6
out=""; head=0
while [ $# -gt 0 ]; do
  case "$1" in *redirect_url*) head=1 ;; -o) out="$2"; shift ;; esac; shift
done
if [ "$head" = 1 ]; then printf 'https://github.com/abe238/fastsecrets/releases/tag/v%s' "$FAKE_LATEST"; exit 0; fi
# The fake install.sh: --prefix P --version vX
cat >"$out" <<'Y'
echo "install.sh $*" >>"$LOG"
printf '%s\n' "${4#v}" >"$2/libexec/fastsecrets/0.5.0/VERSION"
Y
X
cat >"$STUB/cargo" <<'X'
#!/bin/sh
echo "cargo $*" >>"$LOG"
[ -n "${FAKE_CARGO_FAIL:-}" ] && exit 101
v=""; root=""
while [ $# -gt 0 ]; do case "$1" in --version) v="$2"; shift ;; --root) root="$2"; shift ;; esac; shift; done
printf '%s\n' "$v" >"$root/libexec/fastsecrets/0.5.0/VERSION"
X
cat >"$STUB/brew" <<'X'
#!/bin/sh
echo "brew $*" >>"$LOG"
case "$1" in
  --prefix) echo "$FAKE_BREW_PREFIX" ;;
  upgrade) printf '%s\n' "$FAKE_LATEST" >"$FAKE_BREW_CELLAR/libexec/fastsecrets/0.5.0/VERSION" ;;
esac
X
chmod +x "$STUB"/*
export PATH="$STUB:$PATH" FAKE_LATEST=0.6.0
U() { "$1/libexec/fastsecrets/0.5.0/fastsecrets-update" "${@:2}"; }

# ---- tarball (install.sh) ----
P="$T/local"; mk_copy "$P"
rc "an unknown option is a usage error" 2 U "$P" --nope
out="$(U "$P" --check 2>&1)"; r=$?
eq "--check with a newer release: exit 3" "$r" "3"
has "--check names both versions" "$out" "0.5.0 -> 0.6.0"
has "--check names the install kind" "$out" "tarball"
eq "--check changes nothing" "$(cat "$(V "$P")")" "0.5.0"
: >"$LOG"
out="$(U "$P" 2>&1)"; r=$?
eq "tarball upgrade: exit 0" "$r" "0"
has "tarball upgrade: says so" "$out" "now 0.6.0"
has "it downloads that release's install.sh" "$(cat "$LOG")" "raw.githubusercontent.com/abe238/fastsecrets/v0.6.0/install.sh"
has "and runs it for this prefix and version" "$(cat "$LOG")" "install.sh --prefix $(cd "$P" && pwd -P) --version v0.6.0"
out="$(U "$P" 2>&1)"; r=$?
eq "current: exit 0" "$r" "0"
has "current: says it is the latest" "$out" "0.6.0 is the latest release"
rc "current: --check exit 0" 0 U "$P" --check

# Newer than the latest release (a source build): nothing to do.
printf '0.7.0\n' >"$(V "$P")"
has "a newer local build is left alone" "$(U "$P" 2>&1)" "newer than the latest release"
eq "and not downgraded" "$(cat "$(V "$P")")" "0.7.0"
# Version order is numeric, not text: 0.10.0 is newer than 0.9.0.
printf '0.9.0\n' >"$(V "$P")"
FAKE_LATEST=0.10.0 rc "0.10.0 is newer than 0.9.0" 3 U "$P" --check

# A new binary killed by something else right after it answers 'version' (exit 137): its
# answer counts, as before the time limit. Only the time limit's own kill makes it "no answer".
Q="$T/killed"; mk_copy "$Q"
cat >"$Q/bin/fastsecrets" <<'X'
#!/bin/sh
d="$(cd "$(dirname "$0")/.." && pwd -P)"
[ "$1" = version ] && { echo "fastsecrets $(cat "$d/libexec/fastsecrets/0.5.0/VERSION")"; kill -9 $$; }
exit 1
X
out="$(U "$Q" 2>&1)"; r=$?
eq "a binary killed after it answers: exit 0" "$r" "0"
has "a binary killed after it answers: its answer is read" "$out" "now 0.6.0"
hasnt "a binary killed after it answers: no time-out" "$out" "not 0.6.0"
echo "test-update: ran a new binary that is killed after it answers 'version': exit $r"

# Offline: refused, nothing changed.
printf '0.5.0\n' >"$(V "$P")"
out="$(FAKE_OFFLINE=1 U "$P" 2>&1)"; r=$?
eq "offline: exit 1" "$r" "1"
has "offline: says why" "$out" "cannot reach GitHub"
eq "offline: nothing changed" "$(cat "$(V "$P")")" "0.5.0"

# ---- cargo ----
C="$T/cargo"; mk_copy "$C"
printf '[v1]\n"fastsecrets 0.5.0 (registry+https://github.com/rust-lang/crates.io-index)" = ["fastsecrets"]\n' >"$C/.crates.toml"
has "--check sees a cargo install" "$(U "$C" --check 2>&1)" "installed with cargo"
: >"$LOG"
out="$(U "$C" 2>&1)"; r=$?
eq "cargo upgrade: exit 0" "$r" "0"
has "it runs cargo install for that version and root" "$(cat "$LOG")" "cargo install fastsecrets --locked --version 0.6.0 --root $(cd "$C" && pwd -P)"
has "then the new binary's setup-libexec" "$(cat "$LOG")" "setup-libexec $(cd "$C" && pwd -P)"
printf '0.5.0\n' >"$(V "$C")"
out="$(FAKE_CARGO_FAIL=1 U "$C" 2>&1)"; r=$?
eq "cargo failure: exit 1" "$r" "1"
has "cargo failure: says crates.io may lag" "$out" "crates.io"

# ---- Homebrew ----
B="$T/brew"; K="$B/Cellar/fastsecrets/0.5.0"; mk_copy "$K"
mkdir -p "$B/bin"; ln -s "$K/bin/fastsecrets" "$B/bin/fastsecrets"
export FAKE_BREW_PREFIX="$B" FAKE_BREW_CELLAR="$K"
has "--check sees a Homebrew install" "$(U "$K" --check 2>&1)" "installed with brew"
: >"$LOG"
out="$(U "$K" 2>&1)"; r=$?
eq "brew upgrade: exit 0" "$r" "0"
has "it runs brew upgrade on the tap formula" "$(cat "$LOG")" "brew upgrade abe238/tap/fastsecrets"
hasnt "and not cargo" "$(cat "$LOG")" "cargo install"

# A tap that has not caught up: the upgrade is reported as not done.
printf '0.5.0\n' >"$(V "$K")"
printf '#!/bin/sh\necho "brew $*" >>"$LOG"; [ "$1" = --prefix ] && echo "$FAKE_BREW_PREFIX"; exit 0\n' >"$STUB/brew"
out="$(U "$K" 2>&1)"; r=$?
eq "an upgrade that did not land: exit 1" "$r" "1"
has "and says what the binary reports" "$out" "not 0.6.0"

# A Mac's hourly job written by 1.1.0 or earlier: the updater gives it the form an upgrade
# cannot stop and reloads it, before it upgrades. (A uname that says Darwin; the launchctl
# only records.)
FM="$T/fakemac"; mkdir -p "$FM"
printf '#!/bin/sh\n[ "$*" = -s ] && { echo Darwin; exit 0; }\nexec /usr/bin/uname "$@"\n' >"$FM/uname"
printf '#!/bin/sh\necho "launchctl $*" >>"$LOG"\n[ "$1" != print ] || printf "\\tprogram = %%s\\n" "${FAKE_PROGRAM:-}"\nexit 0\n' >"$FM/launchctl"
chmod +x "$FM"/*
JOB="$HOME/Library/LaunchAgents/com.fastsecrets.sync.plist"; mkdir -p "$(dirname "$JOB")"
printf '<dict>\n  <array><string>/p/bin/fastsecrets</string><string>sync</string><string>run</string></array>\n</dict>\n' >"$JOB"
J="$T/job-prefix"; mk_copy "$J"; : >"$LOG"
rc "--check leaves the job alone" 3 env PATH="$FM:$PATH" "$J/libexec/fastsecrets/0.5.0/fastsecrets-update" --check
has "its file is as it was" "$(cat "$JOB")" "<string>/p/bin/fastsecrets</string><string>sync</string>"
rc "an upgrade with such a job: exit 0" 0 env FAKE_PROGRAM=/p/bin/fastsecrets PATH="$FM:$PATH" "$J/libexec/fastsecrets/0.5.0/fastsecrets-update"
has "the job starts through /bin/sh" "$(cat "$JOB")" '<string>/bin/sh</string><string>-c</string><string>exec &quot;$0&quot; sync run</string><string>/p/bin/fastsecrets</string>'
has "launchd read it again" "$(cat "$LOG")" "launchctl bootstrap gui/$(id -u) $JOB"
eq "before the upgrade" "$(grep -nE 'bootstrap|install.sh --prefix' "$LOG" | cut -d: -f2 | cut -c1-9 | tr '\n' ' ')" "launchctl install.s "
# Its file converted before, by the job's own run, and the old job still loaded: reloaded.
up() { printf '0.5.0\n' >"$(V "$J")"; : >"$LOG"; env PATH="$FM:$PATH" "$J/libexec/fastsecrets/0.5.0/fastsecrets-update" >/dev/null 2>&1; }
FAKE_PROGRAM=/p/bin/fastsecrets; export FAKE_PROGRAM; yes "an upgrade after that" up
has "the loaded old job is reloaded" "$(cat "$LOG")" "launchctl bootstrap"
# The new job loaded, or none: nothing is reloaded, nor started.
for FAKE_PROGRAM in /bin/sh ""; do
  yes "an upgrade with '$FAKE_PROGRAM' loaded" up
  hasnt "no reload" "$(cat "$LOG")" "launchctl boot"
done
FAKE_PROGRAM=/p/bin/fastsecrets; rm -f "$JOB"
yes "an upgrade with the old job loaded and no file" up
hasnt "it is not unloaded" "$(cat "$LOG")" "launchctl boot"
unset FAKE_PROGRAM

# No binary three levels up (a source checkout: there the "prefix" is the checkout's
# parent): refused before any network call, so nothing can be installed next to it.
X="$T/nobin/a/b/c"; mkdir -p "$X"; cp "$SRC"/* "$X/"
: >"$LOG"
out="$("$X/fastsecrets-update" 2>&1)"; r=$?
eq "no binary at <prefix>/bin: exit 1" "$r" "1"
has "and says why" "$out" "no fastsecrets binary at $(cd "$T/nobin" && pwd -P)/bin/fastsecrets; run update from an installed fastsecrets"
eq "and calls nothing" "$(cat "$LOG")" ""
echo "test-update: ran the updater with no binary three levels up: exit $r"

has "help lists update" "$(S help 2>&1)" "update [--check]"
yes "help update works" S help update
finish
