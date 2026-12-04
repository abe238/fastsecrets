# shellcheck shell=bash
# tests/bash/lib.sh - a throwaway sandbox for every test. Sourced by each test-*.sh.
#
# SANDBOX ONLY. Nothing in this suite reads or writes the real store, the real key, the
# real state dir or the macOS keychain, and nothing snapshots them either:
#   - HOME itself is moved into a fresh temp dir, so a path a test forgets to name still
#     resolves inside it; SECRETS_DIR, AGE_KEY and the state dir are set inside it too;
#   - the backend is 'age', so no read or write goes to a keychain;
#   - launchctl, crontab, security, osascript, pbcopy, pbpaste and sudo are replaced on
#     PATH by stubs that fail, so a path that would reach the login session, the
#     keychain, the clipboard or root cannot (the one absolute path, /usr/bin/dscl in
#     'export', sits behind a terminal check that no test passes);
#   - the tests that need the real keychain search list, the real clipboard or the
#     Secure Enclave chip are skipped unless FASTSECRETS_TEST_SYSTEM=1.
# The bash scripts are tested directly through a stand-in dispatcher ($FS) that does
# what the fastsecrets binary does for a non-native command: exec the sibling script.
# The binary's own hand-off is tested by `cargo test` (tests/frontdoor.rs).
set -uo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$(cd "$TESTS/../../libexec/fastsecrets" && pwd)"
TEST_NAME="$(basename "$0" .sh)"

T="$(mktemp -d)"
export HOME="$T/home"; mkdir -p "$HOME"
unset SECRETS_DIR AGE_KEY SECRETS_STATE_DIR XDG_STATE_HOME XDG_CONFIG_HOME GIT_CONFIG_GLOBAL \
      SECRETS_KEYCHAIN SECRETS_ALLOW_KEYCHAIN SECRETS_AGENT EDITOR VISUAL
# A test must behave the same whether a person or an agent runs it.
unset CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_THREAD_ID CODEX_SHELL CODEX_SANDBOX \
      CODEX_CI GEMINI_CLI CURSOR_AGENT OPENCODE
export SECRETS_BACKEND=age
export SECRETS_DIR="$HOME/.config/fastsecrets" AGE_KEY="$HOME/.config/age/key.txt" SECRETS_STATE_DIR="$T/state"
export SECRETS_PASTEBOARD="fastsecrets-test-$$" SECRETS_COPY_SECONDS=2 SECRETS_LOCK_WAIT=30
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin"
# A person's Terminal is a UTF-8 locale; launchd and cron are C. Run in the UTF-8 one,
# where bash matches character ranges by collation and the bugs were.
unset LC_ALL LC_COLLATE LC_CTYPE
if [ "$(uname -s)" = "Darwin" ]; then export LANG=en_US.UTF-8; else export LANG=C.UTF-8; fi
git config --global user.name "secrets test"
git config --global user.email "test@example.invalid"
git config --global commit.gpgsign false
git config --global init.defaultBranch main

# launchd and cron belong to the login session and the account, not to HOME: if the
# install guard in fastsecrets-sync ever broke, a test would unload the real hourly job or
# rewrite the real crontab. Inside the sandbox both commands simply fail.
system_tests() { [ "${FASTSECRETS_TEST_SYSTEM:-}" = 1 ]; }
mkdir -p "$T/nope"
printf '#!/bin/sh\nexit 1\n' >"$T/nope/launchctl"
stubs="crontab sudo"
system_tests || stubs="$stubs security osascript pbcopy pbpaste"
for c in $stubs; do cp "$T/nope/launchctl" "$T/nope/$c"; done
chmod +x "$T/nope"/*
export PATH="$T/nope:$PATH"
case "$HOME" in "$T"/*) ;; *) echo "lib.sh: HOME is not inside the sandbox; refusing to run" >&2; exit 1 ;; esac

# The stand-in for the binary's hand-off (bash side only; see the header).
mkdir -p "$T/fsbin"
cat >"$T/fsbin/fastsecrets" <<EOF
#!/bin/bash
L="$BIN"
c="\${1:-help}"; [ \$# -gt 0 ] && shift
case "\$c" in
  help|-h|--help) exec "\$L/fastsecrets-help" "\$@" ;;
  version|-V|--version) echo "fastsecrets \$(cat "\$L/VERSION")"; exit 0 ;;
esac
case "\$c" in delete|remove) c=rm ;; esac  # as src/handoff.rs canonical()
case "\$c" in *[!a-z]*|'') echo "fastsecrets: no such command: \$c" >&2; exit 2 ;; esac
[ -f "\$L/fastsecrets-\$c" ] || { echo "fastsecrets: no such command: \$c" >&2; exit 2; }
exec "\$L/fastsecrets-\$c" "\$@"
EOF
chmod +x "$T/fsbin/fastsecrets"
FS="$T/fsbin/fastsecrets"

PASS=0; FAIL=0
pass() { PASS=$((PASS+1)); }
fail() { FAIL=$((FAIL+1)); echo "  FAIL [$TEST_NAME] $*" >&2; }
# eq DESC GOT WANT
eq() { if [ "$2" = "$3" ]; then pass; else fail "$1: wanted '$3', got '$2'"; fi; }
# yes DESC CMD...   passes when CMD succeeds
yes() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then pass; else fail "$d (exit $?)"; fi; }
# no DESC CMD...    passes when CMD fails
no() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$d (succeeded, should have been refused)"; else pass; fi; }
# rc DESC WANT CMD...   passes when CMD exits WANT
rc() { local d="$1" w="$2" g; shift 2; "$@" >/dev/null 2>&1; g=$?; if [ "$g" = "$w" ]; then pass; else fail "$d: wanted exit $w, got $g"; fi; }
# has DESC TEXT NEEDLE / hasnt DESC TEXT NEEDLE
has() { case "$2" in *"$3"*) pass ;; *) fail "$1: '$3' not found in: $(printf '%s' "$2" | head -3)" ;; esac; }
hasnt() { case "$2" in *"$3"*) fail "$1: '$3' should not appear" ;; *) pass ;; esac; }

S() { "$FS" "$@"; }
# The store lock is a kernel lock on a file. lock_busy: is someone holding it right now?
# hold_lock SECONDS: hold it, as a running edit would.
lock_busy() { ! perl -e 'use Fcntl ":flock"; open(my $f, ">>", $ARGV[0]) or exit 0; exit(flock($f, LOCK_EX | LOCK_NB) ? 0 : 1)' "$SECRETS_DIR/.edit.lock"; }
hold_lock() { exec perl -e 'use Fcntl ":flock"; open(my $f, ">>", $ARGV[0]) or die; flock($f, LOCK_EX) or die; sleep $ARGV[1]' "$SECRETS_DIR/.edit.lock" "$1"; }
# E EDITOR SCOPE: an interactive edit, on a pseudo-terminal as a person would run it.
E() { local ed="$1"; shift; python3 -I "$TESTS/pty.py" -- env EDITOR="$ed" "$FS" edit "$@"; }

_cleanup_hooks=""
finish() {
  eval "$_cleanup_hooks"
  [ -n "${SECRETS_KEYCHAIN:-}" ] && security delete-keychain "$SECRETS_KEYCHAIN" >/dev/null 2>&1
  rm -rf "${T:?}"
  echo "$TEST_NAME: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
}
trap 'rm -rf "${T:?}"' EXIT

# A store with two scopes, a bare "origin", and a key for a second machine:
#   all  -> this machine + the server      mac -> this machine only
mk_store() {
  mkdir -p "$HOME/.config/age" "$SECRETS_DIR/store" "$SECRETS_DIR/recipients"
  chmod 700 "$HOME/.config/age"
  age-keygen -o "$AGE_KEY" 2>/dev/null
  age-keygen -o "$T/server.key" 2>/dev/null
  ME="$(age-keygen -y "$AGE_KEY")"; SERVER="$(age-keygen -y "$T/server.key")"
  printf '# me\n%s\n# server\n%s\n' "$ME" "$SERVER" >"$SECRETS_DIR/recipients/all.txt"
  printf '# me\n%s\n' "$ME" >"$SECRETS_DIR/recipients/mac.txt"
  printf 'ALPHA=alpha-value-1\nBETA=beta value with spaces\n' | age -R "$SECRETS_DIR/recipients/all.txt" -o "$SECRETS_DIR/store/all.env.age"
  printf 'GAMMA=gamma-value-3\n' | age -R "$SECRETS_DIR/recipients/mac.txt" -o "$SECRETS_DIR/store/mac.env.age"
  printf '.edit.lock\n' >"$SECRETS_DIR/.gitignore"
  git -C "$SECRETS_DIR" init -q
  git -C "$SECRETS_DIR" add .
  git -C "$SECRETS_DIR" commit -qm init
  git init -q --bare "$T/origin.git"
  git -C "$SECRETS_DIR" remote add origin "$T/origin.git"
  git -C "$SECRETS_DIR" push -q -u origin main 2>/dev/null
}

# Run a command as the second machine: its own clone, key and state.
mk_server() { git clone -q "$T/origin.git" "$T/server/.config/fastsecrets" 2>/dev/null; }
as_server() { SECRETS_DIR="$T/server/.config/fastsecrets" AGE_KEY="$T/server.key" SECRETS_STATE_DIR="$T/server-state" "$@"; }

# What is in a scope, decrypted with this machine's key.
plain() { age -d -i "$AGE_KEY" "$SECRETS_DIR/store/$1.${2:-env}.age"; }

# A throwaway keychain file, so the real `security` code paths run without touching the
# login keychain. macOS only.
mk_keychain() {
  export SECRETS_KEYCHAIN="$T/test.keychain-db" SECRETS_BACKEND=keychain
  security create-keychain -p test "$SECRETS_KEYCHAIN"
  security set-keychain-settings "$SECRETS_KEYCHAIN"
  security unlock-keychain -p test "$SECRETS_KEYCHAIN"
}

# Drive a command through a pseudo-terminal, answering each prompt that ends in a colon.
#   pty ANSWER... -- CMD ARG...
pty() { python3 -I "$TESTS/pty.py" "$@"; }

is_mac() { [ "$(uname -s)" = "Darwin" ]; }
skip() { echo "$TEST_NAME: skipped ($*)"; rm -rf "${T:?}"; exit 0; }
