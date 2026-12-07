#!/bin/bash
# This machine's key: a plain file anywhere, a Secure Enclave key on a Mac, and the
# whole tool working the same on top of either.
. "$(dirname "$0")/lib.sh"

rc "showing a key that does not exist fails" 1 S key
pub="$(S key new --file 2>/dev/null)"
has "new --file prints a public key" "$pub" "age1"
eq "it is private" "$(ls -l "$FASTSECRETS_KEY" | cut -c1-10)" "-rw-------"
eq "show prints the same public key" "$(S key 2>/dev/null)" "$pub"
has "show says what kind it is" "$(S key 2>&1 >/dev/null)" "plain key file"
no "an existing key is never replaced" S key new --file
eq "and it was not" "$(S key 2>/dev/null)" "$pub"
rc "an unknown argument is a usage error" 2 S key nope

# A plugin identity carries its public key in a comment; age-keygen -y cannot read it.
mkdir -p "$T/fake"; printf '# created: now\n# public key: age1tag1fakefakefake\nAGE-PLUGIN-SE-1FAKE\n' >"$T/fake/key"
eq "a plugin identity's public key is read from its file" "$(FASTSECRETS_KEY="$T/fake/key" "$FS" key 2>/dev/null)" "age1tag1fakefakefake"
has "and it is recognized as Secure Enclave" "$(FASTSECRETS_KEY="$T/fake/key" "$FS" key 2>&1 >/dev/null)" "Secure Enclave"

if ! is_mac || ! command -v age-plugin-se >/dev/null 2>&1 || ! system_tests; then
  echo "  (skipping the Secure Enclave chip tests: needs a Mac, age-plugin-se and FASTSECRETS_TEST_SYSTEM=1)"
  finish; exit $?
fi

# ---- a real Secure Enclave key, used as this machine's key for everything ----
# A second sandbox home, so the chip key starts from nothing.
export HOME="$T/home2"
export FASTSECRETS_DIR="$HOME/.fastsecrets/store" FASTSECRETS_KEY="$HOME/.fastsecrets/key.txt"
mkdir -p "$FASTSECRETS_DIR/store" "$FASTSECRETS_DIR/recipients"
cp "$T/home/.gitconfig" "$HOME/.gitconfig"
pub="$(S key new 2>/dev/null)"
has "on a Mac the new key is a Secure Enclave key" "$(S key 2>&1 >/dev/null)" "Secure Enclave"
has "its public key is the kind age can encrypt to with no plugin" "$pub" "age1tag1"
no "the file holds no exportable private key" grep -q 'AGE-SECRET-KEY' "$FASTSECRETS_KEY"
age-keygen -o "$T/server.key" 2>/dev/null; SERVER="$(age-keygen -y "$T/server.key")"
printf '# me\n%s\n# server\n%s\n' "$pub" "$SERVER" >"$FASTSECRETS_DIR/recipients/all.txt"
printf '# me\n%s\n' "$pub" >"$FASTSECRETS_DIR/recipients/mac.txt"
# Encrypt the way the Linux server would: with no plugin on the PATH.
printf 'ALPHA=alpha-value-1\n' | env PATH=/usr/bin:/bin "$(command -v age)" -R "$FASTSECRETS_DIR/recipients/all.txt" -o "$FASTSECRETS_DIR/store/all.env.age"
eq "a machine without the plugin can encrypt to the chip key" "$?" "0"
printf 'GAMMA=gamma-value-3\n' | age -R "$FASTSECRETS_DIR/recipients/mac.txt" -o "$FASTSECRETS_DIR/store/mac.env.age"
git -C "$FASTSECRETS_DIR" init -q; git -C "$FASTSECRETS_DIR" add .; git -C "$FASTSECRETS_DIR" commit -qm init
git init -q --bare "$T/origin2.git"; git -C "$FASTSECRETS_DIR" remote add origin "$T/origin2.git"; git -C "$FASTSECRETS_DIR" push -q -u origin main 2>/dev/null

eq "get decrypts through the chip" "$(S get ALPHA)" "alpha-value-1"
has "list works" "$(S list)" "GAMMA"
yes "set works" bash -c "printf 'delta-4' | '$FS' set DELTA --scope mac"
eq "and reads back" "$(S get DELTA)" "delta-4"
yes "re-encrypt works" S edit --reencrypt all
eq "the server key still reads the shared scope" "$(age -d -i "$T/server.key" "$FASTSECRETS_DIR/store/all.env.age" | head -1)" "ALPHA=alpha-value-1"
no "the server key cannot read the Mac scope" age -d -i "$T/server.key" "$FASTSECRETS_DIR/store/mac.env.age"
has "load works" "$(S load 2>&1)" "verified"
yes "logins work" bash -c "printf 'pw' | '$FS' login set site.example --user u"
eq "run works" "$(S run ALPHA -- sh -c 'printf %s "$ALPHA"')" "alpha-value-1"
out="$(S verify 2>&1)"; r=$?
eq "verify passes on a chip key" "$r" "0"
has "and reports it" "$out" "Secure Enclave"
# The point of it: the file alone is useless without this machine's plugin and chip.
no "the identity file decrypts nothing without the plugin" env PATH=/usr/bin:/bin "$(command -v age)" -d -i "$FASTSECRETS_KEY" "$FASTSECRETS_DIR/store/mac.env.age"
finish
