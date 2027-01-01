#!/bin/bash
# The hourly sync: one run logs one line, a failure is recorded with its output, and
# it refuses to install itself from a source checkout. Installed, the job it writes runs
# the binary's 'sync run' at a path with no version in it, and only when that binary is there.
. "$(dirname "$0")/lib.sh"
mk_store
mk_server

rc "no subcommand is a usage error" 2 S sync
rc "an unknown subcommand is a usage error" 2 S sync nope
has "status before any run" "$(S sync status 2>&1)" "no successful sync recorded"

yes "a run succeeds" as_server "$FS" sync run
log="$(cat "$T/server-state/sync.log")"
has "it logs one line with the result" "$log" "rc=0 verified"
eq "one line per run" "$(wc -l <"$T/server-state/sync.log" | tr -d ' ')" "1"
yes "it records when it last synced" test -s "$T/server-state/last-sync"
has "status shows the last success" "$(as_server "$FS" sync status 2>&1)" "last success"
eq "the log is private" "$(ls -l "$T/server-state/sync.log" | cut -c1-10)" "-rw-------"

# A sync brings a change across with nobody running 'fastsecrets load'.
printf 'via-sync' | S set VIASYNC --scope all >/dev/null 2>&1
as_server "$FS" sync run >/dev/null 2>&1
eq "a sync run picks up a new secret" "$(as_server "$FS" get VIASYNC)" "via-sync"

# A failing run is recorded, with why, and exits non-zero.
git -C "$T/server/.fastsecrets/store" remote set-url origin "$T/gone.git"
rc "a failed run exits non-zero" 1 as_server "$FS" sync run
log="$(cat "$T/server-state/sync.log")"
has "the failure is logged" "$log" "rc=1"
has "with the reason" "$log" "git pull failed"
hasnt "no value is ever in the sync log" "$log" "via-sync"
git -C "$T/server/.fastsecrets/store" remote set-url origin "$T/origin.git"

# Installing from a checkout that is not the store would run that code hourly.
out="$(S sync install 2>&1)"; r=$?
eq "install from another checkout is refused" "$r" "1"
has "and says why" "$out" "run it from the installed fastsecrets"
no "nothing was installed" test -e "$HOME/Library/LaunchAgents/com.fastsecrets.sync.plist"

# ---- sync install from an installed copy (plan D12) ----
# The job runs the binary at a path with no version in it, never a helper script, and only
# when that binary is there. launchctl and crontab are recording stubs inside $T: they log
# or keep the text and load nothing. They are checked to be the ones found before any run.
VER="$(cat "$BIN/VERSION")"
PLIST="$HOME/Library/LaunchAgents/com.fastsecrets.sync.plist"
REC="$T/rec"; mkdir -p "$REC"
printf '#!/bin/sh\necho "launchctl $*" >>"%s/launchctl.log"\nexit 0\n' "$T" >"$REC/launchctl"
# The crontab stub keeps one crontab in crontab.txt: -l prints it (exit 1 when there is
# none), - replaces it once its input ends.
printf '#!/bin/sh\ncase "$1" in -l) cat "%s/crontab.txt" 2>/dev/null || exit 1 ;; -) cat >"%s/crontab.new" && mv "%s/crontab.new" "%s/crontab.txt" ;; esac\n' \
  "$T" "$T" "$T" "$T" >"$REC/crontab"
chmod +x "$REC"/*
job() { if is_mac; then cat "$PLIST" 2>/dev/null; else cat "$T/crontab.txt" 2>/dev/null; fi; }
# install PREFIX_HELPERS STATE_DIR: sync install run by the installed helper itself.
SI() { PATH="$REC:$PATH" FASTSECRETS_STATE_DIR="$2" "$1/fastsecrets-sync" install; }
if [ "$(PATH="$REC:$PATH" command -v launchctl)" != "$REC/launchctl" ] || [ "$(PATH="$REC:$PATH" command -v crontab)" != "$REC/crontab" ]; then
  fail "the recording stubs for launchctl and crontab are not the ones found; sync install not run"
  finish; exit 1
fi

IP="$T/inst"; H="$IP/libexec/fastsecrets/$VER"
mkdir -p "$H"; cp "$BIN"/* "$H/"
# No binary at <prefix>/bin/fastsecrets: refused with one line, nothing written.
out="$(SI "$H" "$T/new/state" 2>&1)"; r=$?
eq "install with no binary: exit 1" "$r" "1"
eq "with one line" "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" "1"
has "that names the binary's path" "$out" "$IP/bin/fastsecrets"
no "no job was written" test -n "$(job)"
no "no state dir was made" test -e "$T/new"
# A binary that is not executable: the same.
mkdir -p "$IP/bin"; printf '#!/bin/sh\nexit 0\n' >"$IP/bin/fastsecrets"; chmod 644 "$IP/bin/fastsecrets"
rc "install with a binary that cannot run: exit 1" 1 SI "$H" "$T/new/state"
no "no job was written" test -n "$(job)"
no "no state dir was made" test -e "$T/new"
# The binary is there: the job runs '<prefix>/bin/fastsecrets sync run'.
chmod 755 "$IP/bin/fastsecrets"
out="$(SI "$H" "$T/new/state" 2>&1)"; r=$?
eq "install: exit 0" "$r" "0"
if is_mac; then
  has "the job runs the binary's sync run" "$(job)" "<array><string>/bin/sh</string><string>-c</string><string>exec &quot;\$0&quot; sync run</string><string>$IP/bin/fastsecrets</string></array>"
  has "launchctl loaded that file" "$(cat "$T/launchctl.log")" "bootstrap gui/$(id -u) $PLIST"
else
  has "the job runs the binary's sync run" "$(job)" "17 * * * * $IP/bin/fastsecrets sync run >/dev/null 2>&1 # fastsecrets-sync"
fi
hasnt "no version number in the job" "$(job)" "$VER"
hasnt "no helper folder in the job" "$(job)" "libexec"
# _private_dir made the missing state dir, mode 700.
eq "the state dir was made private" "$(ls -ld "$T/new/state" | cut -c1-10)" "drwx------"
yes "and the install time recorded" test -s "$T/new/state/sync-installed"
rm -f "$PLIST" "$T/crontab.txt"

# Homebrew: the job runs the stable opt/ link, never the versioned Cellar path, and only
# when that link leads to a binary.
K="$T/brew/Cellar/fastsecrets/$VER"; HB="$K/libexec/fastsecrets/$VER"
mkdir -p "$HB" "$K/bin" "$T/brew/opt"; cp "$BIN"/* "$HB/"
printf '#!/bin/sh\nexit 0\n' >"$K/bin/fastsecrets"; chmod 755 "$K/bin/fastsecrets"
rc "Homebrew with no opt link: exit 1" 1 SI "$HB" "$T/brew-state"
no "no job was written" test -n "$(job)"
ln -s "$K" "$T/brew/opt/fastsecrets"
rc "Homebrew: exit 0" 0 SI "$HB" "$T/brew-state"
has "the job runs the opt link" "$(job)" "$T/brew/opt/fastsecrets/bin/fastsecrets"
hasnt "never the Cellar folder" "$(job)" "Cellar"
rm -f "$PLIST" "$T/crontab.txt"

# ---- sync run checks the store itself (plan D9) ----
# Nobody watches the job: a store it must not read is a failed run, logged with the line.
NS="$T/ns-state"
rc "sync run with no store: exit 1" 1 env FASTSECRETS_DIR="$T/no-store" FASTSECRETS_STATE_DIR="$NS" "$FS" sync run
has "logged with the no-store line" "$(cat "$NS/sync.log" 2>/dev/null)" "rc=1 fastsecrets: no store at $T/no-store; run: fastsecrets init"
mkdir -p "$T/newer-store"; printf '2\n' >"$T/newer-store/format"
rc "sync run on a format it does not read: exit 1" 1 env FASTSECRETS_DIR="$T/newer-store" FASTSECRETS_STATE_DIR="$NS" "$FS" sync run
has "logged with the binary's line" "$(tail -n 2 "$NS/sync.log")" \
  "rc=1 fastsecrets: $T/newer-store/format is not one this version reads (a newer fastsecrets made it, or it is damaged)"
# A setup that fails is a failed run too, and logged: nothing in sync run exits before its
# log line. A TMPDIR it cannot write to (no scratch folder could be made there), and no
# binary path from the hand-off.
mkdir -p "$T/ro-tmp"; chmod 500 "$T/ro-tmp"
rc "sync run with a TMPDIR it cannot write to: exit 1" 1 env TMPDIR="$T/ro-tmp" FASTSECRETS_DIR="$T/no-store" FASTSECRETS_STATE_DIR="$T/tmp-state" "$FS" sync run
chmod 700 "$T/ro-tmp"
has "and its rc=1 line is logged" "$(cat "$T/tmp-state/sync.log" 2>/dev/null)" "rc=1 fastsecrets: no store at $T/no-store; run: fastsecrets init"
rc "sync run with no binary path: exit 1" 1 env _FASTSECRETS_BIN= FASTSECRETS_STATE_DIR="$T/nobin-state" "$BIN/fastsecrets-sync" run
has "and its rc=1 line is logged" "$(cat "$T/nobin-state/sync.log" 2>/dev/null)" "rc=1 fastsecrets sync: cannot find the fastsecrets binary that started this helper"
no "and no message file is left" test -e "$NS/sync.err"
# The no-store line sync run logs (bash's _no_store_line) is the binary's own line
# (store::report), byte for byte: its first line, before the 0.x notice the traps here
# bring. A control byte in the path is a '?' in both.
for d in "$T/no-store" "$T/no$(printf '\t')store"; do
  want="$(env FASTSECRETS_DIR="$d" "$_FASTSECRETS_BIN" get NAME 2>&1 >/dev/null | head -n 1)"
  has "setup: the binary's no-store line" "$want" "fastsecrets: no store at "
  env FASTSECRETS_DIR="$d" FASTSECRETS_STATE_DIR="$T/eq-state" "$FS" sync run >/dev/null 2>&1
  got="$(grep ' rc=1 ' "$T/eq-state/sync.log" 2>/dev/null | tail -n 1)"
  eq "the logged no-store line is the binary's ($(printf '%q' "$d"))" "${got#* rc=1 }" "$want"
done

# ---- the hourly job of 0.6.0 after a Homebrew upgrade (plan 5.6, T14) ----
# 0.6.0's job runs `/bin/bash <brew>/opt/fastsecrets/libexec/fastsecrets/fastsecrets-sync run`.
# The formula puts a stand-in at that flat path in the 1.0 keg.
formula="$(cat "$TESTS/../../packaging/homebrew/fastsecrets.rb")"
has "the formula copies the stand-in to the flat path" "$formula" \
  'cp libexec/"fastsecrets/#{version}/_fastsecrets-old-job", libexec/"fastsecrets/fastsecrets-sync"'
has "and makes it executable" "$formula" 'chmod 0755, libexec/"fastsecrets/fastsecrets-sync"'
# An old keg with opt linked to it; then a 1.0 keg laid out as the formula makes it, and opt
# moved to it, as `brew upgrade` does.
KB="$T/kb"; OLDK="$KB/Cellar/fastsecrets/0.6.0"; NEWK="$KB/Cellar/fastsecrets/$VER"
mkdir -p "$OLDK/bin" "$OLDK/libexec/fastsecrets" "$KB/opt"
printf '#!/bin/bash\nprintf "ran\\n" >>"%s/old-keg-ran"\n' "$T" >"$OLDK/libexec/fastsecrets/fastsecrets-sync"
chmod 755 "$OLDK/libexec/fastsecrets/fastsecrets-sync"
ln -s "$OLDK" "$KB/opt/fastsecrets"
mkdir -p "$NEWK/bin" "$NEWK/libexec/fastsecrets/$VER"
cp "$BIN"/* "$NEWK/libexec/fastsecrets/$VER/"
cp "$_FASTSECRETS_BIN" "$NEWK/bin/fastsecrets"
cp "$NEWK/libexec/fastsecrets/$VER/_fastsecrets-old-job" "$NEWK/libexec/fastsecrets/fastsecrets-sync"
chmod 0755 "$NEWK/libexec/fastsecrets/fastsecrets-sync"
rm "$KB/opt/fastsecrets"; ln -s "$NEWK" "$KB/opt/fastsecrets"
# The job's line, run by hand as launchd or cron runs it: a HOME of its own, a bare PATH.
KH="$T/keghome"; mkdir -p "$KH"
kenv=(env -i HOME="$KH" PATH="$T/decoys:$T/nope:/usr/bin:/bin" LANG="$LANG" GIT_CONFIG_GLOBAL="$HOME/.gitconfig")
oldjob() { "${kenv[@]}" /bin/bash "$KB/opt/fastsecrets/libexec/fastsecrets/fastsecrets-sync" run; }
khome() { (cd "$KH" && find . -print | LC_ALL=C sort); }
# No store yet: nothing, exit 0, nothing made.
before="$(khome)"
rc "the old job with no store: exit 0" 0 oldjob
eq "and nothing was made in its HOME" "$(khome)" "$before"
no "the 0.6.0 script is gone with its keg" test -e "$T/old-keg-ran"
# A store made by init: the stand-in hands the hour to 1.0's sync run, which runs load (a
# stand-in here that says it ran) and logs it.
yes "setup: init in the job's HOME" "${kenv[@]}" "$KB/opt/fastsecrets/bin/fastsecrets" init --file
printf '#!/bin/bash\nprintf "ran\\n" >>"%s/keg-load-ran"\necho "load: stand-in"\n' "$T" >"$NEWK/libexec/fastsecrets/$VER/fastsecrets-load"
rc "the old job with a store: exit 0" 0 oldjob
eq "it ran 1.0's load once" "$(cat "$T/keg-load-ran" 2>/dev/null)" "ran"
has "and 1.0's sync log has the run" "$(cat "$KH/.fastsecrets/state/sync.log" 2>/dev/null)" "rc=0 load: stand-in"
# A store this version does not read: a failed run, with the binary's line in 1.0's log.
printf '2\n' >"$KH/.fastsecrets/store/format"
rc "the old job on a refused store: exit 1" 1 oldjob
has "the refused line is in 1.0's sync log" "$(tail -n 2 "$KH/.fastsecrets/state/sync.log")" \
  "rc=1 fastsecrets: $KH/.fastsecrets/store/format is not one this version reads"
eq "and load did not run" "$(cat "$T/keg-load-ran")" "ran"
no "the 0.6.0 script never ran" test -e "$T/old-keg-ran"

# ---- T14's last clause: sync install replaces 0.6.0's job ----
# Until then sync status and verify name it. 0.6.0 wrote the same label and the same
# marker; its job runs its helper script, 1.0's runs the binary.
want="a 0.x job is installed; run: fastsecrets sync install"
if is_mac; then
  mkdir -p "$(dirname "$PLIST")"
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n  <key>Label</key><string>com.fastsecrets.sync</string>\n  <key>ProgramArguments</key>\n  <array><string>/bin/bash</string><string>%s/fastsecrets-sync</string><string>run</string></array>\n</dict>\n</plist>\n' \
    "$KB/opt/fastsecrets/libexec/fastsecrets" >"$PLIST"
else
  printf '5 4 * * * echo another job\n17 * * * * /bin/bash %s/fastsecrets-sync run >/dev/null 2>&1 # fastsecrets-sync\n' \
    "$KB/opt/fastsecrets/libexec/fastsecrets" >"$T/crontab.txt"
fi
has "sync status names the 0.x job" "$(PATH="$REC:$PATH" S sync status 2>&1)" "fastsecrets sync: $want"
has "verify warns of it" "$(PATH="$REC:$PATH" S verify 2>&1)" "warning: $want"
rc "sync install over it: exit 0" 0 SI "$H" "$T/new/state"
if is_mac; then
  has "the plist is 1.0's" "$(job)" "<array><string>/bin/sh</string><string>-c</string><string>exec &quot;\$0&quot; sync run</string><string>$IP/bin/fastsecrets</string></array>"
  hasnt "nothing of the 0.x job is left" "$(job)" "fastsecrets-sync</string>"
else
  eq "one marker line is left" "$(grep -c '# fastsecrets-sync$' "$T/crontab.txt")" "1"
  has "and it is 1.0's" "$(job)" "17 * * * * $IP/bin/fastsecrets sync run >/dev/null 2>&1 # fastsecrets-sync"
  has "another job is kept" "$(job)" "5 4 * * * echo another job"
fi
hasnt "sync status no longer names a 0.x job" "$(PATH="$REC:$PATH" S sync status 2>&1)" "0.x job"
hasnt "nor does verify" "$(PATH="$REC:$PATH" S verify 2>&1)" "0.x job"
rm -f "$PLIST" "$T/crontab.txt"

# ---- the paths in the job, escaped or refused ----
# mk_prefix DIR: an installed copy at DIR (helpers in DIR/libexec/fastsecrets/VER, a binary
# that runs at DIR/bin/fastsecrets); prints the helpers folder.
mk_prefix() {
  mkdir -p "$1/bin" "$1/libexec/fastsecrets/$VER"; cp "$BIN"/* "$1/libexec/fastsecrets/$VER/"
  printf '#!/bin/sh\nexit 0\n' >"$1/bin/fastsecrets"; chmod 755 "$1/bin/fastsecrets"
  printf '%s' "$1/libexec/fastsecrets/$VER"
}
# refused DESC HELPERS STATE_DIR: install refused with one line that says why, and nothing
# written. (A file system that cannot make the folder would refuse too, with another line.)
refused() {
  local before out r; before="$(job)"
  out="$(SI "$2" "$3" 2>&1)"; r=$?
  eq "$1: exit 1" "$r" "1"
  eq "$1: one line" "$(printf '%s\n' "$out" | wc -l | tr -d ' ')" "1"
  has "$1: that the job's file cannot carry it" "$out" "cannot carry; nothing was installed"
  eq "$1: the job is as it was" "$(job)" "$before"
  no "$1: no state dir was made" test -e "$3"
}
if is_mac; then
  # The plist is XML: & < > " ' as entities, read back by plutil as the path itself.
  PX="$T/odd &<>\"' prefix"; HX="$(mk_prefix "$PX")"; SX="$T/odd &<>\"' state"
  rc "install from a prefix with & < > \" ': exit 0" 0 SI "$HX" "$SX"
  yes "the plist is well-formed" plutil -lint "$PLIST"
  eq "the job runs that path" "$(plutil -extract ProgramArguments.3 raw -o - "$PLIST")" "$PX/bin/fastsecrets"
  eq "its log is in that state dir" "$(plutil -extract StandardOutPath raw -o - "$PLIST")" "$SX/sync.launchd.log"
  eq "the label as before" "$(plutil -extract Label raw -o - "$PLIST")" "com.fastsecrets.sync"
  rm -f "$PLIST"
  # A control character, or bytes that are not UTF-8, cannot go into a plist.
  refused "a tab in the prefix" "$(mk_prefix "$T/tab$(printf '\t')prefix")" "$T/tab-state"
  refused "a state dir that is not UTF-8" "$H" "$T/bad$(printf '\377')state"
else
  # cron: a plain path as before (pinned above), any other in single quotes, and the marker
  # still at the end. Another job in the crontab stays.
  printf '5 4 * * * echo another job\n' >"$T/crontab.txt"
  PX="$T/sp ace"; HX="$(mk_prefix "$PX")"
  rc "install from a prefix with a space: exit 0" 0 SI "$HX" "$T/sp-state"
  has "the path is quoted" "$(job)" "17 * * * * '$PX/bin/fastsecrets' sync run >/dev/null 2>&1 # fastsecrets-sync"
  eq "one marker line" "$(grep -c '# fastsecrets-sync$' "$T/crontab.txt")" "1"
  has "another job is kept" "$(job)" "5 4 * * * echo another job"
  # cron reads % as a newline, and ' cannot sit inside the quotes: refused, as is a control
  # character, with the crontab as it was.
  refused "a % in the prefix" "$(mk_prefix "$T/pc%prefix")" "$T/pc-state"
  refused "a ' in the prefix" "$(mk_prefix "$T/q'prefix")" "$T/q-state"
  refused "a tab in the prefix" "$(mk_prefix "$T/tab$(printf '\t')prefix")" "$T/tab-state"
fi
rm -f "$PLIST" "$T/crontab.txt"

# ---- an upgrade must not stop a Mac's job ----
# launchd refuses a program that changed since the login that loaded its job. The job of
# 1.1.1 starts /bin/sh, which does not change; the one of 1.1.0 and before is named, and
# converted. On Linux too, with a uname that says Darwin: the code only asks uname, launchctl
# and the plist. The launchctl here answers print with what $T/lprint holds (exit 113, no
# such job, without it; $T/nodomain: no login session) and fails bootstrap while
# $T/bootfail holds a number above 0.
FM="$T/fakemac"; mkdir -p "$FM"
printf '#!/bin/sh\n[ "$*" = -s ] && { echo Darwin; exit 0; }\nexec /usr/bin/uname "$@"\n' >"$FM/uname"
cat >"$FM/launchctl" <<X
#!/bin/sh
echo "launchctl \$*" >>"$T/fm.log"
case "\$1" in
  print)
    [ ! -e "$T/nodomain" ] || exit 113
    case "\$2" in */com.fastsecrets.sync) cat "$T/lprint" 2>/dev/null || exit 113 ;; esac ;;
  bootstrap)
    n="\$(cat "$T/bootfail" 2>/dev/null || echo 0)"
    [ "\$n" -le 0 ] || { echo \$((n-1)) >"$T/bootfail"; exit 5; } ;;
esac
exit 0
X
chmod +x "$FM"/*
MS="$T/mac-state"
mac() { env PATH="$FM:$PATH" FASTSECRETS_STATE_DIR="$MS" FASTSECRETS_DIR="$T/no-store" "$FS" "$@"; }
# A 1.1.0 job with an edit by hand in it, as the README describes for the keychain backend.
direct_plist() {
  mkdir -p "$(dirname "$PLIST")"
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">\n<dict>\n  <key>Label</key><string>com.fastsecrets.sync</string>\n  <key>ProgramArguments</key>\n  <array><string>/opt/a &amp; b/bin/fastsecrets</string><string>sync</string><string>run</string></array>\n  <key>EnvironmentVariables</key>\n  <dict><key>FASTSECRETS_BACKEND</key><string>keychain</string></dict>\n</dict>\n</plist>\n' >"$PLIST"
}
shell_line='<array><string>/bin/sh</string><string>-c</string><string>exec &quot;$0&quot; sync run</string><string>/opt/a &amp; b/bin/fastsecrets</string></array>'
risk="the next upgrade can stop the hourly sync; run: fastsecrets sync install"
stopped="macOS stopped the hourly sync after an upgrade; run: fastsecrets sync install"
direct_plist; LD='\tprogram = /opt/a & b/bin/fastsecrets\n\tlast exit code = 0\n'
LS='\tprogram = /bin/sh\n\targuments = {\n\t\t/opt/a & b/bin/fastsecrets\n\t}\n\tlast exit code = 0\n'
printf "$LD" >"$T/lprint"
has "status: the 1.1.0 job is at risk" "$(mac sync status 2>&1)" "fastsecrets sync: $risk"
printf '  state = not running\n  last exit reason = OS_REASON_CODESIGNING\n' >"$T/lprint"
has "status: a job macOS stopped" "$(mac sync status 2>&1)" "fastsecrets sync: $stopped"
rm "$T/lprint"
has "status: a job that is not loaded" "$(mac sync status 2>&1)" "installed but not loaded; run: fastsecrets sync install"
: >"$T/nodomain"
hasnt "no login session: not called unloaded" "$(mac sync status 2>&1)" "not loaded"
rm "$T/nodomain"; printf "$LD" >"$T/lprint"
if is_mac; then
  # verify, on a sound store: a stopped or unloaded job is a problem, one at risk a warning.
  vm() { env PATH="$FM:$PATH" FASTSECRETS_DIR="$FASTSECRETS_DIR" "$FS" verify --offline 2>&1; }
  has "verify warns of a job at risk" "$(vm)" "warning: $risk"
  printf '  last exit reason = OS_REASON_CODESIGNING\n' >"$T/lprint"
  out="$(vm)"; r=$?
  has "verify: a stopped job is a problem" "$out" "problem: $stopped"
  eq "and fails" "$r" "1"
  printf "$LD" >"$T/lprint"
fi
# The hourly run gives its own job the new form, and reloads nothing (that would end it).
: >"$T/fm.log"
rc "a run of the 1.1.0 job (no store here: exit 1)" 1 mac sync run
has "its file has the new form" "$(cat "$PLIST")" "$shell_line"
has "an edit by hand is kept" "$(cat "$PLIST")" "<key>FASTSECRETS_BACKEND</key><string>keychain</string>"
has "the log says so" "$(cat "$MS/sync.log")" "the job now starts through /bin/sh"
hasnt "nothing was reloaded" "$(cat "$T/fm.log")" "bootstrap"
no "no half-written file is left" ls "$(dirname "$PLIST")"/.fastsecrets-sync.*
# launchd still holds the old job until the next login or reload, whatever the file says.
has "status: still at risk while the old job is loaded" "$(mac sync status 2>&1)" "fastsecrets sync: $risk"
printf "$LS" >"$T/lprint"
hasnt "status: no longer at risk once the new one is" "$(mac sync status 2>&1)" "sync install"
before="$(cat "$PLIST")"; mac sync run >/dev/null 2>&1
eq "the next run leaves the file as it is" "$(cat "$PLIST")" "$before"
eq "and does not say it again" "$(grep -c 'now starts through' "$MS/sync.log")" "1"
# What the job starts: sh hands over to the program at that path, whatever is there by then.
mkdir -p "$T/sh job"; printf '#!/bin/sh\necho "ran $*"\n' >"$T/sh job/fastsecrets"; chmod 755 "$T/sh job/fastsecrets"
eq "the job's line runs the binary" "$(/bin/sh -c 'exec "$0" sync run' "$T/sh job/fastsecrets")" "ran sync run"
# sync install: the new form, and a bootstrap that fails while the old job goes is retried.
echo 2 >"$T/bootfail"; : >"$T/fm.log"
rc "install: a slow bootout is waited for" 0 env PATH="$FM:$PATH" FASTSECRETS_STATE_DIR="$MS" "$H/fastsecrets-sync" install
eq "three tries" "$(grep -c bootstrap "$T/fm.log")" "3"
has "the new form" "$(cat "$PLIST")" '<string>exec &quot;$0&quot; sync run</string><string>'"$IP/bin/fastsecrets</string></array>"
echo 9 >"$T/bootfail"
rc "install: launchd refuses for good: exit 1" 1 env PATH="$FM:$PATH" FASTSECRETS_STATE_DIR="$MS" "$H/fastsecrets-sync" install
rm -f "$T/bootfail"
# sync install over this install's own job keeps an edit by hand, in the old form and the new.
inst() { env PATH="$FM:$PATH" FASTSECRETS_STATE_DIR="$1" "$H/fastsecrets-sync" install; }
# Off a Mac a stand-in for plutil: it prints the file. On a Mac the real one is used.
if [ "$(/usr/bin/uname -s 2>/dev/null || uname -s)" != Darwin ]; then
  printf '#!/bin/sh\nfor f; do :; done; cat "$f"\n' >"$FM/plutil"; chmod +x "$FM/plutil"
fi
new_line='<string>exec &quot;$0&quot; sync run</string><string>'"$IP/bin/fastsecrets</string></array>"
perl -0777 -pi -e 's{<string>/bin/sh</string><string>-c</string><string>[^<]*</string>(<string>[^<]*</string>)}{$1<string>sync</string><string>run</string>}; s{<integer>3600}{<integer>900}' "$PLIST"
has "setup: a 1.1.0 job with an edit" "$(cat "$PLIST")" "<array><string>$IP/bin/fastsecrets</string><string>sync</string><string>run</string></array>"
chmod 600 "$PLIST"
rc "install over it: exit 0" 0 inst "$MS"
has "converted" "$(cat "$PLIST")" "$new_line"
has "the edit is kept" "$(cat "$PLIST")" "<integer>900</integer>"
eq "and the file's mode" "$(ls -l "$PLIST" | cut -c1-10)" "-rw-------"
rc "install again: exit 0" 0 inst "$MS"
has "the edit is still there" "$(cat "$PLIST")" "<integer>900</integer>"
# The same job as plutil and PlistBuddy write it: a tag a line, and plain quotes.
perl -0777 -pi -e 's/></>\n\t</g; s/&quot;/"/g' "$PLIST"
rc "install over a file plutil wrote: exit 0" 0 inst "$MS"
has "the edit is still there" "$(cat "$PLIST")" "<integer>900</integer>"
# Another state folder, a file plutil refuses or another program's job: written anew.
rc "install with another state folder: exit 0" 0 inst "$T/mac-state2"
has "its log is there" "$(cat "$PLIST")" "<string>$T/mac-state2/sync.launchd.log</string>"
has "and the file is new" "$(cat "$PLIST")" "<integer>3600</integer>"
printf '#!/bin/sh\nexit 1\n' >"$FM/plutil"; chmod +x "$FM/plutil"; perl -pi -e 's{<integer>3600}{<integer>900}' "$PLIST"
rc "install over a damaged file: exit 0" 0 inst "$T/mac-state2"
has "a new file" "$(cat "$PLIST")" "<integer>3600</integer>"
direct_plist; rc "install over another program's job: exit 0" 0 inst "$MS"
hasnt "a new file" "$(cat "$PLIST")" "/opt/a"
# A plist that is a link to a file elsewhere stays one.
direct_plist; mv "$PLIST" "$T/linked.plist"; ln -s "$T/linked.plist" "$PLIST"
mac sync run >/dev/null 2>&1
yes "a linked file stays a link" test -L "$PLIST"
has "and is converted" "$(cat "$T/linked.plist")" "$shell_line"
rm -f "$PLIST" "$T/lprint"
finish
