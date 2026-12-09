# shellcheck shell=bash
# tests/bash/lib.sh - a throwaway sandbox for every test. Sourced by each test-*.sh.
#
# SANDBOX ONLY. Nothing in this suite reads or writes the real store, the real key, the
# real state dir or the macOS keychain, and nothing snapshots them either:
#   - HOME itself is moved into a fresh temp dir, so a path a test forgets to name still
#     resolves inside it; FASTSECRETS_DIR, FASTSECRETS_KEY and the state dir are set inside it too;
#   - the backend is 'age', so no read or write goes to a keychain;
#   - launchctl, crontab, security, osascript, pbcopy, pbpaste and sudo (and, always,
#     tmutil and fdesetup) are replaced on
#     PATH by stubs that fail, so a path that would reach the login session, the
#     keychain, the clipboard or root cannot (the one absolute path, /usr/bin/dscl in
#     'export', sits behind a terminal check that no test passes);
#   - age, age-keygen and age-plugin-se are decoys first on PATH that log each start, and
#     finish() fails the test file if one started: no helper runs stock age;
#   - the tests that need the real keychain search list, the real clipboard or the
#     Secure Enclave chip are skipped unless FASTSECRETS_TEST_SYSTEM=1;
#   - traps (plan T9): a made-up 0.x store, key and state sit at the old default folders
#     under this HOME and at trap folders that every old variable name points to. 1.0.0
#     never reads an old name or opens an old folder, so finish() fails the test file
#     unless every trap is byte for byte as it was made.
# The bash scripts are tested directly through a stand-in dispatcher ($FS) that does
# what the fastsecrets binary does for a non-native command: exec the sibling script.
# `key` goes to a copy of the built binary, which answers it. The binary's own hand-off
# is tested by `cargo test` (tests/frontdoor.rs).
set -uo pipefail

TESTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN="$(cd "$TESTS/../../libexec/fastsecrets" && pwd)"
TEST_NAME="$(basename "$0" .sh)"

T="$(mktemp -d)"
export HOME="$T/home"; mkdir -p "$HOME"
unset FASTSECRETS_DIR FASTSECRETS_KEY FASTSECRETS_STATE_DIR XDG_CONFIG_HOME GIT_CONFIG_GLOBAL \
      FASTSECRETS_KEYCHAIN FASTSECRETS_ALLOW_KEYCHAIN EDITOR VISUAL
# A test must behave the same whether a person or an agent runs it.
unset FASTSECRETS_AGENT SECRETS_AGENT CLAUDECODE CLAUDE_CODE_ENTRYPOINT AI_AGENT CODEX_THREAD_ID \
      CODEX_SHELL CODEX_SANDBOX CODEX_CI GEMINI_CLI CURSOR_AGENT OPENCODE
export FASTSECRETS_BACKEND=age
export FASTSECRETS_DIR="$HOME/.fastsecrets/store" FASTSECRETS_KEY="$HOME/.fastsecrets/key.txt" FASTSECRETS_STATE_DIR="$T/state"
export FASTSECRETS_PASTEBOARD="fastsecrets-test-$$" FASTSECRETS_COPY_SECONDS=2 FASTSECRETS_LOCK_WAIT=30

# ---- traps (plan T9) -------------------------------------------------------------
# Every name 0.x read points at a trap folder, or holds a value that would change the
# outcome if it were read (a backend that does not exist, a lock said to be held, ...).
# SECRETS_AGENT is not here: 1.0.0 reads it on purpose, as an agent marker (plan D6).
TRAP="$T/trap"
export SECRETS_DIR="$TRAP/old-store" AGE_KEY="$TRAP/old-key.txt" SECRETS_STATE_DIR="$TRAP/old-state" \
       XDG_STATE_HOME="$TRAP/xdg-state" SECRETS_BACKEND="$TRAP/not-a-backend" SECRETS_KEYCHAIN="$TRAP/old.keychain-db" \
       SECRETS_ALLOW_KEYCHAIN=1 SECRETS_PASTEBOARD="$TRAP/pasteboard" SECRETS_COPY_SECONDS=1 SECRETS_LOCK_WAIT=1 \
       SECRETS_FAST_TRACE=1 _SECRETS_AUDIT_OP=trap-op _SECRETS_LOCK_HELD=1 _SECRETS_RUN_MASKED=1 \
       _SECRETS_KEEP_EXPIRED=1 _SECRETS_KIND=trap _SECRETS_OP=trap-op
# A made-up 0.x store, key and state, at the old default folders and at the traps.
for d in "$HOME/.config/fastsecrets" "$TRAP/old-store"; do
  mkdir -p "$d/store" "$d/recipients"
  printf 'made-up decoy, not age\n' >"$d/store/all.env.age"
  printf '# decoy\nage1decoy\n' >"$d/recipients/all.txt"
done
for f in "$HOME/.config/age/key.txt" "$TRAP/old-key.txt"; do
  mkdir -p "$(dirname "$f")"; printf '# decoy key, protects nothing\nAGE-SECRET-KEY-DECOY\n' >"$f"
done
for d in "$HOME/.local/state/fastsecrets" "$TRAP/old-state" "$TRAP/xdg-state/fastsecrets"; do
  mkdir -p "$d"
  printf '2020-01-01T00:00:00Z\tget\tDECOY_FROM_0X\t-\t1:decoy\t/decoy\n' >"$d/access.log"
  printf 'fastsecrets-index 2\ndecoy\n' >"$d/fast-index"
done
# Every trap folder and file: path, mode, size, modification time and a file's sha256. A
# folder's modification time changes when anything is added to it or removed from it.
_trap_snapshot() {
  perl -MDigest::SHA -MTime::HiRes=lstat -e '
    sub walk { my ($p) = @_; my @s = lstat($p) or do { print "$p missing\n"; return };
      my $sum = -f _ ? Digest::SHA->new(256)->addfile($p)->hexdigest : "";
      printf "%s %o %d %.6f %s\n", $p, $s[2], $s[7], $s[9], $sum;
      if (-d _) { opendir(my $h, $p) or die; walk("$p/$_") for sort grep { !/^\.\.?$/ } readdir $h } }
    walk($_) for @ARGV' "$TRAP" "$_trap_home/.config" "$_trap_home/.local"
}
_trap_home="$HOME"  # fixed here: a test may move HOME later
_traps_at_start="$(_trap_snapshot)"
_check_traps() {
  local now hit; now="$(_trap_snapshot)"
  if [ "$now" = "$_traps_at_start" ]; then pass
  else fail "an old variable or an old default folder was used (plan T9): $(diff <(printf '%s\n' "$_traps_at_start") <(printf '%s\n' "$now") | head -5)"; fi
  # A plain read leaves no trace in a snapshot, but an old internal name that was read
  # does: the op it carries ends up in an access log.
  hit="$(find "$T" -name 'access.log*' -type f -exec grep -l 'trap-op' {} + 2>/dev/null)"
  if [ -z "$hit" ]; then pass; else fail "an old internal variable was read: trap-op in $hit"; fi
}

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
# Each stub writes its name (never its arguments) to $T/stubs.log.
mkdir -p "$T/nope"
printf '#!/bin/sh\nprintf "%%s\\n" "${0##*/}" >>"%s/stubs.log"\nexit 1\n' "$T" >"$T/nope/launchctl"
stubs="crontab sudo"
system_tests || stubs="$stubs security osascript pbcopy pbpaste"
for c in $stubs; do cp "$T/nope/launchctl" "$T/nope/$c"; done
# verify's Time Machine and FileVault questions: failing stand-ins in every mode, system
# tests included, so verify says "could not check"; a test that wants an answer puts its
# own first on PATH. Not logged: a question changes nothing.
for c in tmutil fdesetup; do printf '#!/bin/sh\nexit 1\n' >"$T/nope/$c"; done
chmod +x "$T/nope"/*
export PATH="$T/nope:$PATH"
# No helper runs stock age (W5): decoys named age, age-keygen and age-plugin-se come first
# on PATH and write each start, with its arguments, to $T/decoys.log; finish() fails the
# file if there is a line in it.
mkdir -p "$T/decoys"
for c in age age-keygen age-plugin-se; do
  printf '#!/bin/sh\nprintf "%%s\\n" "${0##*/} $*" >>"%s/decoys.log"\nexit 1\n' "$T" >"$T/decoys/$c"
done
chmod +x "$T/decoys"/*
export PATH="$T/decoys:$PATH"
case "$HOME" in "$T"/*) ;; *) echo "lib.sh: HOME is not inside the sandbox; refusing to run" >&2; exit 1 ;; esac

# The built binary, for the commands it answers itself (`key`, `recovery`, `rekey`) and for helpers that call it
# back. A copy in a prefix of its own whose version folder is empty, so no chip helper is
# ever next to it: `key new` without --file finds none. The helpers get its path the way
# the hand-off gives it (_FASTSECRETS_BIN); the stand-in below starts them directly, so it
# sets the variable itself.
FSBIN_SRC="${FASTSECRETS_TEST_BIN:-$TESTS/../../target/debug/fastsecrets}"
[ -x "$FSBIN_SRC" ] || { echo "lib.sh: no built binary at $FSBIN_SRC; run cargo build first (or set FASTSECRETS_TEST_BIN)" >&2; exit 1; }
mkdir -p "$T/prefix/bin" "$T/prefix/libexec/fastsecrets/$(cat "$BIN/VERSION")"
cp "$FSBIN_SRC" "$T/prefix/bin/fastsecrets" || { echo "lib.sh: cannot copy $FSBIN_SRC" >&2; exit 1; }
export _FASTSECRETS_BIN="$T/prefix/bin/fastsecrets"

# The stand-in for the binary's hand-off (bash side only; see the header).
mkdir -p "$T/fsbin"
cat >"$T/fsbin/fastsecrets" <<EOF
#!/bin/bash
L="$BIN"
export _FASTSECRETS_BIN="$_FASTSECRETS_BIN"
c="\${1:-help}"; [ \$# -gt 0 ] && shift
case "\$c" in
  help|-h|--help) exec "\$L/fastsecrets-help" "\$@" ;;
  version|-V|--version) echo "fastsecrets \$(cat "\$L/VERSION")"; exit 0 ;;
  key|recovery|rekey) exec "\$_FASTSECRETS_BIN" "\$c" "\$@" ;;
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
lock_busy() { ! perl -e 'use Fcntl ":flock"; open(my $f, ">>", $ARGV[0]) or exit 0; exit(flock($f, LOCK_EX | LOCK_NB) ? 0 : 1)' "$FASTSECRETS_DIR/.edit.lock"; }
hold_lock() { exec perl -e 'use Fcntl ":flock"; open(my $f, ">>", $ARGV[0]) or die; flock($f, LOCK_EX) or die; sleep $ARGV[1]' "$FASTSECRETS_DIR/.edit.lock" "$1"; }
# E EDITOR SCOPE: an interactive edit, on a pseudo-terminal as a person would run it.
E() { local ed="$1"; shift; python3 -I "$TESTS/pty.py" -- env EDITOR="$ed" "$FS" edit "$@"; }

_cleanup_hooks=""
finish() {
  eval "$_cleanup_hooks"
  _check_traps
  if [ -s "$T/decoys.log" ]; then fail "stock age was run: $(head -3 "$T/decoys.log" | tr '\n' ';')"; else pass; fi
  [ -n "${FASTSECRETS_KEYCHAIN:-}" ] && security delete-keychain "$FASTSECRETS_KEYCHAIN" >/dev/null 2>&1
  rm -rf "${T:?}"
  echo "$TEST_NAME: $PASS passed, $FAIL failed"
  [ "$FAIL" = 0 ]
}
trap 'rm -rf "${T:?}"' EXIT

# mk_key PATH: a new post-quantum file key at PATH, made by the binary (`key new --file`,
# never the chip); prints its recipient, or nothing when that failed. Stock age-keygen is
# not used: 1.3.2 makes a classic key, which age will not mix with post-quantum ones.
mk_key() { FASTSECRETS_KEY="$1" "$_FASTSECRETS_BIN" key new --file 2>/dev/null; }

# A store with two scopes, a bare "origin", and a key for a second machine:
#   all  -> this machine + the server      mac -> this machine only
mk_store() {
  mkdir -p "$HOME/.fastsecrets" "$FASTSECRETS_DIR/store" "$FASTSECRETS_DIR/recipients"
  chmod 700 "$HOME/.fastsecrets"
  ME="$(mk_key "$FASTSECRETS_KEY")"; SERVER="$(mk_key "$T/server.key")"
  case "$ME$SERVER" in age1pq1*age1pq1*) ;; *) echo "lib.sh: the binary did not make the test keys" >&2; exit 1 ;; esac
  printf '# me\n%s\n# server\n%s\n' "$ME" "$SERVER" >"$FASTSECRETS_DIR/recipients/all.txt"
  printf '# me\n%s\n' "$ME" >"$FASTSECRETS_DIR/recipients/mac.txt"
  printf 'ALPHA=alpha-value-1\nBETA=beta value with spaces\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/all.txt" "$FASTSECRETS_DIR/store/all.env.age"
  printf 'GAMMA=gamma-value-3\n' | "$_FASTSECRETS_BIN" _encrypt "$FASTSECRETS_DIR/recipients/mac.txt" "$FASTSECRETS_DIR/store/mac.env.age"
  printf '.edit.lock\n' >"$FASTSECRETS_DIR/.gitignore"
  printf '1\n' >"$FASTSECRETS_DIR/format"  # the store's format file, as init writes it (plan D9)
  git -C "$FASTSECRETS_DIR" init -q
  git -C "$FASTSECRETS_DIR" add .
  git -C "$FASTSECRETS_DIR" commit -qm init
  git init -q --bare "$T/origin.git"
  git -C "$FASTSECRETS_DIR" remote add origin "$T/origin.git"
  git -C "$FASTSECRETS_DIR" push -q -u origin main 2>/dev/null
}

# Run a command as the second machine: its own clone, key and state.
mk_server() { git clone -q "$T/origin.git" "$T/server/.fastsecrets/store" 2>/dev/null; }
as_server() { FASTSECRETS_DIR="$T/server/.fastsecrets/store" FASTSECRETS_KEY="$T/server.key" FASTSECRETS_STATE_DIR="$T/server-state" "$@"; }

# What is in a scope, decrypted with this machine's key (FASTSECRETS_KEY) by the binary.
plain() { "$_FASTSECRETS_BIN" _decrypt "$FASTSECRETS_DIR/store/$1.${2:-env}.age"; }
# opens KEY FILE: the key file KEY opens the store file FILE (the binary's _decrypt; the
# plain text is discarded).
opens() { FASTSECRETS_KEY="$1" "$_FASTSECRETS_BIN" _decrypt "$2" >/dev/null 2>&1; }

# A throwaway keychain file, so the real `security` code paths run without touching the
# login keychain. macOS only.
mk_keychain() {
  export FASTSECRETS_KEYCHAIN="$T/test.keychain-db" FASTSECRETS_BACKEND=keychain
  security create-keychain -p test "$FASTSECRETS_KEYCHAIN"
  security set-keychain-settings "$FASTSECRETS_KEYCHAIN"
  security unlock-keychain -p test "$FASTSECRETS_KEYCHAIN"
}

# Drive a command through a pseudo-terminal, answering each prompt that ends in a colon.
#   pty ANSWER... -- CMD ARG...
pty() { python3 -I "$TESTS/pty.py" "$@"; }

is_mac() { [ "$(uname -s)" = "Darwin" ]; }
skip() { echo "$TEST_NAME: skipped ($*)"; rm -rf "${T:?}"; exit 0; }
