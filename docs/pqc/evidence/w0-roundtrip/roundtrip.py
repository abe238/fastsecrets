#!/usr/bin/env python3
"""W0 round trip: a post-quantum chip key against stock age 1.4.0 and age-plugin-se 0.3.0.

Usage: roundtrip.py SPIKE_DIR STOCK_BIN_DIR FIXTURES_DIR

Keys: one chip key pair made by the stock plugin (`keygen --pq --access-control none`) and
one made by the spike's key maker. Their wrapped forms stay in this process's memory and
reach each program over a pipe on its standard input. Nothing is written to disk but public
recipients and files that hold a dummy value, under SPIKE_DIR/rt, deleted first and last.
No value and no key material is printed. Every child has a time limit, so a hidden prompt
shows up as a loud TIMEOUT.
"""
import os
import shutil
import subprocess
import sys
import time

S, STOCK, FIX = sys.argv[1], sys.argv[2], sys.argv[3]
BIN, RUN = f"{S}/bin", f"{S}/rt"
PLAIN = b"DEMO_TOKEN=dummy-value-not-a-secret\n"
DUMMY = b"dummy-value-not-a-secret"
LIMIT = 30
CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
# Stock tools see the scratch copies and the system folders, nothing else: the installed
# plugin (an older version, in another folder) must not be reachable.
STOCK_ENV = {"PATH": f"{STOCK}:/usr/bin:/bin", "HOME": f"{RUN}/home", "TMPDIR": f"{RUN}/tmp",
             "__CF_USER_TEXT_ENCODING": f"0x{os.getuid():X}:0x0:0x0"}
results = []


def polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def bech32(hrp, data):
    acc, bits, d5 = 0, 0, []
    for byte in data:
        acc = (acc << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            d5.append((acc >> bits) & 31)
    if bits:
        d5.append((acc << (5 - bits)) & 31)
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    chk = polymod(exp + d5 + [0] * 6) ^ 1
    d5 += [(chk >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CH[x] for x in d5)


def bech32_decode(s):
    s = s.lower()
    hrp, _, rest = s.rpartition("1")
    d5 = [CH.index(c) for c in rest]
    exp = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    if polymod(exp + d5) != 1:
        return None, None
    acc, bits, out = 0, 0, bytearray()
    for v in d5[:-6]:
        acc = (acc << 5) | v
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 255)
    return hrp, bytes(out)


def run(argv, env, stdin=b""):
    """Returns (exit status or 'TIMEOUT', stdout, stderr). Never raises on a slow child."""
    try:
        p = subprocess.run(argv, env=env, input=stdin, capture_output=True, timeout=LIMIT)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return "TIMEOUT", b"", b""


def check(name, good, detail=""):
    results.append(good)
    print(f"{'ok    ' if good else 'FAILED'} {name}{(' | ' + detail) if detail else ''}")


def err_text(e):
    # Stock tools print no key material on failure; cut it short anyway.
    return e.decode(errors="replace").strip().replace("\n", " / ")[:300]


def stock_encrypt(rcpts, out, armor=False):
    argv = [f"{STOCK}/age"] + (["-a"] if armor else [])
    for r in rcpts:
        argv += ["-r", r]
    argv += ["-o", out]
    return run(argv, STOCK_ENV, PLAIN)


def stock_decrypt(identity, path):
    return run([f"{STOCK}/age", "-d", "-i", "/dev/stdin", path], STOCK_ENV, identity)


def reader(i, store, identity, backend="helper-kem"):
    env = {"__CF_USER_TEXT_ENCODING": STOCK_ENV["__CF_USER_TEXT_ENCODING"], "PATH": "/usr/bin:/bin",
           "HOME": f"{RUN}/home", "SECRETS_DIR": f"{RUN}/{store}", "AGE_KEY": "/dev/stdin",
           "SECRETS_STATE_DIR": f"{RUN}/state-{i}", "SPIKE_PQ_BACKEND": backend,
           "SPIKE_HELPER": f"{BIN}/pqchip-helper", "SPIKE_DYLIB": f"{BIN}/none.dylib",
           "SPIKE_SOCK": f"{RUN}/none.sock", "SPIKE_DEBUG": "1"}
    return run([f"{BIN}/fastsecrets-spike", "get", "DEMO_TOKEN"], env, identity)


def store(name):
    os.makedirs(f"{RUN}/{name}/store")
    return f"{RUN}/{name}/store/all.env.age"


def inspect(path):
    st, out, _ = run([f"{STOCK}/age-inspect", "--json", path], STOCK_ENV)
    return out.decode(errors="replace").strip() if st == 0 else f"age-inspect failed ({st})"


def main():
    shutil.rmtree(RUN, ignore_errors=True)
    os.makedirs(f"{RUN}/home")
    os.makedirs(f"{RUN}/tmp")
    try:
        return body()
    finally:
        shutil.rmtree(RUN, ignore_errors=True)


def body():
    which = shutil.which("age-plugin-se", path=STOCK_ENV["PATH"])
    st, v_age, _ = run([f"{STOCK}/age", "--version"], STOCK_ENV)
    st2, v_se, _ = run([f"{STOCK}/age-plugin-se", "--version"], STOCK_ENV)
    print(f"stock age {v_age.decode().strip()}, plugin {v_se.decode().strip()}, "
          f"plugin on the test PATH is the scratch copy: {which == f'{STOCK}/age-plugin-se'}")
    if which != f"{STOCK}/age-plugin-se" or v_se.decode().strip() != "v0.3.0" or v_age.decode().strip() != "v1.4.0":
        print("wrong tools on the test PATH; stopping before any key is made")
        return 2

    # ---- key 1: made by the stock plugin ------------------------------------------------
    st, k1, e = run([f"{STOCK}/age-plugin-se", "keygen", "--pq", "--access-control", "none"], STOCK_ENV)
    if st != 0:
        print(f"plugin keygen failed: {st} {err_text(e)}")
        return 1
    with open(f"{S}/keys-made.log", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} plugin 0.3.0 keygen --pq --access-control none: "
                "one post-quantum chip identity; in memory only\n")
    lines = k1.decode().splitlines()
    comments = [ln.split(":")[0] for ln in lines if ln.startswith("#")]
    handles = [ln for ln in lines if ln.startswith("AGE-PLUGIN-SE-1")]
    pubs = [ln.split(":", 1)[1].strip() for ln in lines if ln.startswith("# public key (post-quantum):")]
    classic = [ln.split(":", 1)[1].strip() for ln in lines if ln.startswith("# public key:")]
    print(f"plugin key file: {len(k1)} bytes, {len(lines)} lines, comment lines {comments}, "
          f"{len(handles)} identity line(s)")
    st, r1b, e = run([f"{STOCK}/age-plugin-se", "recipients", "--pq"], STOCK_ENV, k1)
    r1 = r1b.decode().strip()
    check("plugin `recipients --pq` gives one age1tagpq1 recipient", st == 0 and r1.startswith("age1tagpq1") and "\n" not in r1,
          "" if st == 0 else err_text(e))
    check("the recipient equals the key file's `# public key (post-quantum):` comment", pubs == [r1])
    hrp, pub = bech32_decode(r1)
    chrp, cpub = bech32_decode(classic[0]) if len(classic) == 1 else (None, None)
    want = bytes([2 | (pub[-1] & 1)]) + pub[1185:1217] if pub else b""
    check("the plain `# public key:` comment holds the same P-256 point, compressed",
          cpub is not None and cpub == want,
          f"{len(classic)} such comment(s), prefix {chrp}1, {len(cpub) if cpub else 0} bytes, "
          f"same x: {bool(cpub) and cpub[1:] == want[1:]}, same sign byte: {bool(cpub) and cpub[:1] == want[:1]}")
    check("recipient decodes to 1249 bytes (ML-KEM-768 1184, then P-256 65)", hrp == "age1tagpq" and pub is not None and len(pub) == 1249)
    hh, hd = bech32_decode(handles[0]) if len(handles) == 1 else (None, None)
    shape = "not decodable"
    ours = False
    if hd is not None and len(hd) > 4:
        n1 = (hd[0] << 8) | hd[1]
        if 2 + n1 + 2 <= len(hd):
            n2 = (hd[2 + n1] << 8) | hd[2 + n1 + 1]
            ours = 2 + n1 + 2 + n2 == len(hd)
            shape = f"{len(hd)} bytes = 2 + {n1} + 2 + {n2}" + ("" if ours else f" + {len(hd) - (4 + n1 + n2)} more")
        else:
            shape = f"{len(hd)} bytes, first length field {n1} does not fit"
    check("plugin identity has the shape the spike reads (length, P-256 blob, length, ML-KEM blob)",
          hh == "age-plugin-se-" and ours, shape)

    # ---- key 2: made by the spike's key maker, key file composed our way ------------------
    km = subprocess.run([f"{BIN}/keymaker"], capture_output=True, timeout=LIMIT)
    if km.returncode != 0:
        print(f"keymaker failed: exit {km.returncode}")
        return 1
    with open(f"{S}/keys-made.log", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} keymaker: one chip P-256 key, one chip ML-KEM-768 key, "
                "one software P-256 key; in memory only\n")
    import base64
    k = dict(ln.partition(" ")[::2] for ln in km.stdout.decode().splitlines())
    p256_blob, p256_pub = base64.b64decode(k["P256_BLOB"]), base64.b64decode(k["P256_PUB"])
    kem_blob, kem_pub = base64.b64decode(k["MLKEM_BLOB"]), base64.b64decode(k["MLKEM_PUB"])
    print(f"machine: {k['OS']}")
    r2 = bech32("age1tagpq", kem_pub + p256_pub)

    def u16(n):
        return bytes([n >> 8, n & 255])

    handle2 = bech32("age-plugin-se-", u16(len(p256_blob)) + p256_blob + u16(len(kem_blob)) + kem_blob).upper()
    k2 = f"# created: spike\n# access control: none\n# public key: {r2}\n{handle2}\n".encode()
    st, r2b, e = run([f"{STOCK}/age-plugin-se", "recipients", "--pq"], STOCK_ENV, k2)
    check("plugin derives the same recipient from a key file we composed", st == 0 and r2b.decode().strip() == r2,
          "" if st == 0 else err_text(e))

    st, fixr, _ = run([f"{STOCK}/age-keygen", "-y", f"{FIX}/pq-test.identity"], STOCK_ENV)
    file_rcpt = fixr.decode().strip()
    file_id = open(f"{FIX}/pq-test.identity", "rb").read()

    # ---- control: the stock tools alone ----------------------------------------------------
    p = store("c1")
    st, _, e = stock_encrypt([r1], p)
    st2, out, e2 = stock_decrypt(k1, p)
    check("control: stock age writes, stock age + plugin 0.3.0 reads (plugin key)", st == 0 and st2 == 0 and out == PLAIN,
          "" if st == 0 and st2 == 0 else f"{st} {err_text(e)} / {st2} {err_text(e2)}")
    print("   stock file, as age-inspect sees it:", inspect(p)[:400].replace("\n", " "))

    # ---- stock writes, we read --------------------------------------------------------------
    cases = [("plugin key", r1, k1), ("our key", r2, k2)]
    i = 0
    for label, r, ident in cases:
        for armor in (False, True):
            i += 1
            p = store(f"sw{i}")
            st, _, e = stock_encrypt([r], p, armor)
            st2, out, e2 = reader(i, f"sw{i}", ident)
            check(f"stock age writes{' (armored)' if armor else ''}, the reader opens it with the chip ({label})",
                  st == 0 and st2 == 0 and out.rstrip(b"\n") == DUMMY,
                  "" if st == 0 and st2 == 0 else f"write {st} {err_text(e)} / read {st2} {err_text(e2)}")
        i += 1
        p = store(f"sw{i}")
        st, _, e = stock_encrypt([file_rcpt, r], p)
        st2, out, e2 = reader(i, f"sw{i}", ident)
        st3, out3, e3 = reader(i + 100, f"sw{i}", file_id)
        check(f"stock age writes for a file key and the chip key, the reader opens it with the chip ({label})",
              st == 0 and st2 == 0 and out.rstrip(b"\n") == DUMMY,
              "" if st == 0 and st2 == 0 else f"write {st} {err_text(e)} / read {st2} {err_text(e2)}")
        check(f"  and with the file key ({label})", st3 == 0 and out3.rstrip(b"\n") == DUMMY,
              "" if st3 == 0 else f"{st3} {err_text(e3)}")
        for backend in ("helper-both",):
            st2, out, e2 = reader(i + 200, f"sw{i - 2}", ident, backend)
            check(f"  same stock file through backend {backend} ({label})", st2 == 0 and out.rstrip(b"\n") == DUMMY,
                  "" if st2 == 0 else f"{st2} {err_text(e2)}")

    # ---- we write, stock reads --------------------------------------------------------------
    for label, r, ident in cases:
        i += 1
        p = store(f"ww{i}")
        with open(f"{RUN}/ww{i}.recipient", "w") as f:
            f.write(r + "\n")
        m = subprocess.run([f"{BIN}/mkstore", p, f"{RUN}/ww{i}.recipient"], capture_output=True, timeout=LIMIT)
        st2, out, e2 = stock_decrypt(ident, p)
        check(f"the pinned age crate writes, stock age + plugin 0.3.0 reads ({label})",
              m.returncode == 0 and st2 == 0 and out == PLAIN,
              "" if m.returncode == 0 and st2 == 0 else f"write {m.returncode} / read {st2} {err_text(e2)}")
        st3, out3, e3 = reader(i, f"ww{i}", ident)
        check(f"  and the reader opens the same file ({label})", st3 == 0 and out3.rstrip(b"\n") == DUMMY,
              "" if st3 == 0 else f"{st3} {err_text(e3)}")

    # ---- the wrong key must not open anything ------------------------------------------------
    p = store("neg")
    stock_encrypt([r1], p)
    st2, out, _ = reader(900, "neg", k2)
    check("a file for the plugin key does not open with the other chip key", st2 != 0 and DUMMY not in out, f"exit {st2}")
    st2, out, _ = stock_decrypt(k2, p)
    check("  and stock age + plugin refuse it with the other key too", st2 != 0 and PLAIN not in out, f"exit {st2}")

    bad = results.count(False)
    print(f"\n{len(results)} checks, {bad} failed. Chip keys made in this run: 2 identities "
          "(4 chip keys: P-256 and ML-KEM-768 for each), plus one unused software key.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
