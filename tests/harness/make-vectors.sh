#!/bin/bash
# make-vectors.sh OUT_DIR PLAIN TAG_RECIPIENT A132 A140 SE021 SE030
#
# Makes the known-answer files in tests/fixtures with the real Go age CLIs. Every file holds the
# same dummy plaintext (PLAIN = tests/fixtures/vector.plain).
#   TAG_RECIPIENT  the age1tag1 recipient of the software test key (tests/fixtures/p256tag-go-age-1.3.2.recipient)
#   A132, A140     directories holding age + age-keygen 1.3.2 and 1.4.0
#   SE021, SE030   directories holding age-plugin-se 0.2.1 and 0.3.0
# Each call runs age or age-keygen by its path in one of those directories, with a PATH of
# exactly that directory and one plugin directory (where age looks for its plugin). The two
# software identities it makes (X25519 and post-quantum) protect only this dummy plaintext and
# are committed next to the files. Downloaded binaries: run this inside a sandbox.
set -eu
OUT="$1"; PLAIN="$2"; TAG="$3"; A132="$4"; A140="$5"; SE021="$6"; SE030="$7"
[ -d "$OUT" ] || mkdir "$OUT"
umask 077
# The same P-256 point as an age1se1 recipient (bech32 with another prefix).
SE="$(/usr/bin/python3 -I - "$TAG" <<'PY'
import sys
C = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def polymod(v):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; c = 1
    for x in v:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
        for i in range(5):
            c ^= g[i] if (b >> i) & 1 else 0
    return c
def expand(h): return [ord(x) >> 5 for x in h] + [0] + [ord(x) & 31 for x in h]
s = sys.argv[1]; hrp, data = s.rsplit("1", 1)
d = [C.index(x) for x in data]
assert polymod(expand(hrp) + d) == 1 and hrp == "age1tag"
d = d[:-6]; new = "age1se"
p = polymod(expand(new) + d + [0] * 6) ^ 1
print(new + "1" + "".join(C[x] for x in d + [(p >> 5 * (5 - i)) & 31 for i in range(6)]))
PY
)"
run() { local a="$1" s="$2"; shift 2; PATH="$a:$s:/usr/bin:/bin" "$@"; }
if [ ! -f "$OUT/x25519-test.identity" ]; then run "$A132" "$SE021" "$A132/age-keygen" -o "$OUT/x25519-test.identity" 2>/dev/null; fi
if [ ! -f "$OUT/pq-test.identity" ]; then run "$A140" "$SE030" "$A140/age-keygen" -o "$OUT/pq-test.identity" 2>/dev/null; fi
X="$(run "$A132" "$SE021" "$A132/age-keygen" -y "$OUT/x25519-test.identity")"
run "$A140" "$SE030" "$A140/age-keygen" -y -o "$OUT/pq-test.recipient.tmp" "$OUT/pq-test.identity"
enc() { local out="$1" a="$2" s="$3"; shift 3; rm -f "$OUT/$out"; run "$a" "$s" "$a/age" "$@" -o "$OUT/$out" "$PLAIN" 2>/dev/null; }
# p256tag-go-age-1.3.2.age (age 1.3.2 -r TAG) was made the same way for 0.1.0 and is kept as it is.
enc p256tagv2-go-age-1.4.0.age          "$A140" "$SE030" -r "$TAG"
enc piv-p256-age-1.3.2-plugin-0.2.1.age "$A132" "$SE021" -r "$SE"
enc piv-p256-age-1.4.0-plugin-0.3.0.age "$A140" "$SE030" -r "$SE"
enc x25519-go-age-1.3.2.age             "$A132" "$SE021" -r "$X"
enc x25519-go-age-1.4.0.age             "$A140" "$SE030" -r "$X"
enc pq-go-age-1.3.2.age                 "$A132" "$SE021" -R "$OUT/pq-test.recipient.tmp"
enc pq-go-age-1.4.0.age                 "$A140" "$SE030" -R "$OUT/pq-test.recipient.tmp"
enc p256tag-x25519-go-age-1.3.2.age     "$A132" "$SE021" -r "$TAG" -r "$X"
enc p256tagv2-x25519-go-age-1.4.0.age   "$A140" "$SE030" -r "$TAG" -r "$X"
enc p256tagv2-armored-go-age-1.4.0.age  "$A140" "$SE030" -a -r "$TAG"
rm -f "$OUT/pq-test.recipient.tmp"
for f in "$OUT"/*.age; do
  printf '%s\t%s\n' "$(basename "$f")" "$(LC_ALL=C awk '/^---/{exit} /^-> /{printf "%s%s", sep, $2; sep="+"}' "$f")"
done
