#!/usr/bin/env python3
"""SPIKE harness, not product code: times a full `get` for each chip-read design.

Usage: bench.py SPIKE_DIR FIXTURES_DIR N [--quick]

Keys: the keymaker makes one throwaway P-256 key and one throwaway ML-KEM-768 key in the
Secure Enclave, and one throwaway software P-256 key. Their wrapped forms (and the software
scalar) stay in this process's memory and reach each reader over a pipe on its stdin
(AGE_KEY=/dev/stdin). They are never written to disk, and they are gone when this process
exits. Only public recipients and files that hold a dummy value are written, under
SPIKE_DIR/run, which this script deletes first and last.

Timing: as tests/harness/bench.sh does it. A fresh process per call, stdout and stderr to
/dev/null, the clock runs from just before the process is created until it has exited.
Warm = the reader's index is present. Cold = the index is deleted before every call.
Values are never printed.
"""
import base64
import os
import random
import shutil
import subprocess
import sys
import time

S, FIX, N = sys.argv[1], sys.argv[2], int(sys.argv[3])
QUICK = "--quick" in sys.argv
IDLE = "--idle" in sys.argv
# A login shell on macOS carries this variable. Without it CoreFoundation starts more
# slowly, which inflates every program that loads CoreFoundation at launch.
SHELL_ENV = "--shell-env" in sys.argv
BASE = {"__CF_USER_TEXT_ENCODING": f"0x{os.getuid():X}:0x0:0x0"} if SHELL_ENV else {}
BIN, RUN = f"{S}/bin", f"{S}/run"
DUMMY = b"dummy-value-not-a-secret"
CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
W = 52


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


def pct(sorted_ms, p):
    i = int(p / 100 * len(sorted_ms) + 0.999999) - 1
    return sorted_ms[max(i, 0)]


def line(label, ms):
    s = sorted(ms)
    return (f"{label:{W}s} n={len(s):3d} min={s[0]:6.2f} p05={pct(s, 5):6.2f} p50={pct(s, 50):6.2f} "
            f"p95={pct(s, 95):6.2f} p99={pct(s, 99):6.2f} max={s[-1]:7.2f}")


def spawn(argv, env, stdin_bytes, capture=False):
    """One fresh process. Returns (ms, exit status, stdout bytes when captured)."""
    r, w = os.pipe()
    os.write(w, stdin_bytes)
    os.close(w)
    actions = [(os.POSIX_SPAWN_DUP2, r, 0), (os.POSIX_SPAWN_OPEN, 2, "/dev/null", os.O_WRONLY, 0)]
    out_r = None
    if capture:
        out_r, out_w = os.pipe()
        actions.append((os.POSIX_SPAWN_DUP2, out_w, 1))
    else:
        actions.append((os.POSIX_SPAWN_OPEN, 1, "/dev/null", os.O_WRONLY, 0))
    t0 = time.perf_counter()
    pid = os.posix_spawn(argv[0], argv, env, file_actions=actions)
    _, st = os.waitpid(pid, 0)
    t1 = time.perf_counter()
    os.close(r)
    out = b""
    if capture:
        os.close(out_w)
        out = os.read(out_r, 65536)
        os.close(out_r)
    return (t1 - t0) * 1000, st, out


def main():
    print("environment of each read:", "login-shell style (__CF_USER_TEXT_ENCODING set)" if SHELL_ENV else "minimal")
    shutil.rmtree(RUN, ignore_errors=True)
    os.makedirs(f"{RUN}/home")
    os.makedirs(f"{RUN}/empty/store")
    km = subprocess.run([f"{BIN}/keymaker"], capture_output=True)
    if km.returncode != 0:
        print(f"keymaker failed: exit {km.returncode}")
        return 1
    with open(f"{S}/keys-made.log", "a") as f:
        f.write(f"{time.strftime('%Y-%m-%dT%H:%M:%S')} one chip P-256 key, one chip ML-KEM-768 key, "
                "one software P-256 key; in memory only\n")
    k = {}
    for ln in km.stdout.decode().splitlines():
        name, _, val = ln.partition(" ")
        k[name] = val
    p256_blob = base64.b64decode(k["P256_BLOB"])
    p256_pub = base64.b64decode(k["P256_PUB"])
    kem_blob = base64.b64decode(k["MLKEM_BLOB"])
    kem_pub = base64.b64decode(k["MLKEM_PUB"])
    soft = base64.b64decode(k["SOFT_P256_SCALAR"])
    soft_pub = base64.b64decode(k["SOFT_P256_PUB"])
    print(f"machine: {k['OS']}")
    print(f"wrapped key sizes: P-256 {len(p256_blob)} bytes, ML-KEM-768 {len(kem_blob)} bytes; "
          f"public: P-256 {len(p256_pub)}, ML-KEM-768 {len(kem_pub)}")

    pub33 = bytes([2 | (p256_pub[64] & 1)]) + p256_pub[1:33]
    rec = {
        "classic": bech32("age1tag", pub33),
        "pqchip": bech32("age1tagpq", kem_pub + p256_pub),
        "pqsoft": bech32("age1tagpq", kem_pub + soft_pub),
    }

    def ident(pub, handle):
        return (f"# created: spike\n# access control: none\n# public key: {pub}\n"
                f"{bech32('age-plugin-se-', handle).upper()}\n").encode()

    def u16(n):
        return bytes([n >> 8, n & 255])

    ids = {
        "classic": ident(rec["classic"], p256_blob),
        "pqchip": ident(rec["pqchip"], u16(len(p256_blob)) + p256_blob + u16(len(kem_blob)) + kem_blob),
        "pqsoft": ident(rec["pqsoft"], u16(len(soft)) + soft + u16(len(kem_blob)) + kem_blob),
        "pqfile": open(f"{FIX}/pq-test.identity", "rb").read(),
    }
    print("key file sizes: " + ", ".join(f"{n} {len(v)} bytes" for n, v in ids.items()))

    for name, r in rec.items():
        os.makedirs(f"{RUN}/{name}/store")
        with open(f"{RUN}/{name}.recipient", "w") as f:
            f.write(r + "\n")
        subprocess.run([f"{BIN}/mkstore", f"{RUN}/{name}/store/all.env.age", f"{RUN}/{name}.recipient"], check=True)
    os.makedirs(f"{RUN}/pqfile/store")
    subprocess.run([f"{BIN}/mkstore", f"{RUN}/pqfile/store/all.env.age", f"{FIX}/pq-test.identity"], check=True)
    print("store file sizes: " + ", ".join(
        f"{n} {os.path.getsize(f'{RUN}/{n}/store/all.env.age')} bytes" for n in ids))

    sock = f"{RUN}/d.sock"
    daemon = subprocess.Popen([f"{BIN}/pqchip-daemon", sock], stdout=subprocess.PIPE)
    try:
        if daemon.stdout.readline().strip() != b"ready":
            print("daemon did not start")
            return 1
        return measure(km.stdout, ids, sock)
    finally:
        daemon.kill()
        daemon.wait()
        shutil.rmtree(RUN, ignore_errors=True)


def measure(keymaker_out, ids, sock):
    head, head_od = f"{BIN}/fastsecrets-head", f"{BIN}/fastsecrets-head-ondemand"
    builds = {"default": f"{BIN}/fastsecrets-spike", "on demand": f"{BIN}/fastsecrets-spike-ondemand"}
    linked = f"{BIN}/fastsecrets-spike-linked"
    backends = ["helper-both", "helper-both-par", "helper-kem", "dylib-seq", "dylib-par", "dylib-all",
                "dylib-all-par", "daemon-both", "daemon-both-par", "daemon-kem"]
    # (label, program, store, backend, library setting)
    configs = [
        ("file key PQ | 0.6.0 | default", head, "pqfile", None, None),
        ("file key PQ | 0.6.0 | on demand", head_od, "pqfile", None, None),
        ("classic chip | 0.6.0 | default", head, "classic", None, None),
        ("classic chip | 0.6.0 | on demand", head_od, "classic", None, None),
        ("classic chip | spike | default", builds["default"], "classic", None, None),
    ]
    for build, exe in builds.items():
        configs += [(f"PQ chip | {b} | {build}", exe, "pqchip", b, None) for b in backends]
    configs += [(f"PQ chip | {b} | library linked", linked, "pqchip", b, "linked")
                for b in ("dylib-seq", "dylib-par", "dylib-all", "dylib-all-par")]
    for build, exe in builds.items():
        configs += [(f"PQ, P-256 half in file | {b} | {build}", exe, "pqsoft", b, None)
                    for b in ("helper-kem", "dylib-seq", "dylib-par", "daemon-kem")]

    def env_for(i, store, backend, lib):
        e = {**BASE, "PATH": "/usr/bin:/bin", "HOME": f"{RUN}/home", "SECRETS_DIR": f"{RUN}/{store}",
             "AGE_KEY": "/dev/stdin", "SECRETS_STATE_DIR": f"{RUN}/state-{i}"}
        if backend:
            e.update({"SPIKE_PQ_BACKEND": backend, "SPIKE_HELPER": f"{BIN}/pqchip-helper",
                      "SPIKE_DYLIB": lib or f"{BIN}/libpqchip.dylib", "SPIKE_SOCK": sock})
        return e

    ok = True
    for i, (label, exe, store, backend, lib) in enumerate(configs):
        _, st, out = spawn([exe, "get", "DEMO_TOKEN"], env_for(i, store, backend, lib), ids[store], capture=True)
        good = st == 0 and out.rstrip(b"\n") == DUMMY
        print(f"round trip  {label:{W}s} {'ok' if good else 'FAILED'} (exit status {st})")
        if not good:
            ok = False
            e = dict(env_for(i, store, backend, lib), SPIKE_DEBUG="1")
            p = subprocess.run([exe, "get", "DEMO_TOKEN"], env=e, input=ids[store], capture_output=True)
            print("   stderr:", p.stderr.decode(errors="replace").strip()[:400])
    if not ok:
        return 1

    if IDLE:
        # Reads spaced 2 seconds apart, so nothing is still warm from the read before.
        want = ["file key PQ | 0.6.0 | default", "PQ chip | helper-kem | default",
                "file key PQ | 0.6.0 | on demand", "classic chip | 0.6.0 | on demand", "classic chip | 0.6.0 | default",
                "PQ chip | helper-kem | on demand", "PQ chip | dylib-par | on demand", "PQ chip | daemon-both | on demand",
                "PQ chip | helper-both | on demand"]
        if "--idle-focus" in sys.argv:
            want = ["file key PQ | 0.6.0 | default", "classic chip | 0.6.0 | default", "classic chip | 0.6.0 | on demand",
                    "PQ chip | helper-kem | default", "PQ chip | helper-kem | on demand", "PQ chip | daemon-both | on demand"]
        rows = [(i, c) for i, c in enumerate(configs) if c[0] in want]
        shuffle = "--shuffle" in sys.argv
        rng = random.Random(20261207)
        ms = {c[0]: [] for _, c in rows}
        fails = 0
        for _ in range(N):
            if shuffle:
                # A new order each round, so no row always follows the same neighbor.
                rng.shuffle(rows)
            for i, (label, exe, store, backend, lib) in rows:
                time.sleep(2.0)
                t, st, _ = spawn([exe, "get", "DEMO_TOKEN"], env_for(i, store, backend, lib), ids[store])
                ms[label].append(t)
                fails += st != 0
        print(f"\nfull read after 2 s of rest (ms), load average {os.getloadavg()[0]:.2f}, failed calls: {fails}")
        print("row order:", "shuffled each round" if shuffle else "fixed")
        for _, c in sorted(rows):
            print(line(c[0], ms[c[0]]))
        return 1 if fails else 0

    # Chip steps inside one process, with the same keys.
    p = subprocess.run([f"{BIN}/probe"], input=keymaker_out, capture_output=True)
    print("\nchip steps inside one process (ms):")
    print(p.stdout.decode().rstrip())

    n_start = 20 if QUICK else 300
    starts = [("empty program (/usr/bin/true)", ["/usr/bin/true"], dict(BASE), b""),
              ("helper start, no chip call", [f"{BIN}/pqchip-helper", "--noop"], dict(BASE), b"")]
    # A reader pointed at an empty store stops right after it has read the key file.
    for name, exe in (("0.6.0 default", head), ("0.6.0 on demand", head_od), ("spike, library linked", linked)):
        e = dict(env_for(0, "empty", None, None))
        starts.append((f"reader start, no read ({name})", [exe, "get", "DEMO_TOKEN"], e, ids["pqfile"]))
    got = {s[0]: [] for s in starts}
    for _ in range(5):
        for name, argv, e, inp in starts:
            got[name] += [spawn(argv, e, inp)[0] for _ in range(n_start // 5 + 2)][2:]
    print("\nprocess starts (ms):")
    for name, *_ in starts:
        print(line(name, got[name]))

    rounds = 1 if QUICK else 6
    per = max(N // rounds, 1)
    for mode in ("warm", "cold"):
        ms = {c[0]: [] for c in configs}
        fails = 0
        for _ in range(rounds):
            for i, (label, exe, store, backend, lib) in enumerate(configs):
                e = env_for(i, store, backend, lib)
                index = f"{RUN}/state-{i}/fast-index"
                for _ in range(per):
                    if mode == "cold":
                        try:
                            os.unlink(index)
                        except FileNotFoundError:
                            pass
                    t, st, _ = spawn([exe, "get", "DEMO_TOKEN"], e, ids[store])
                    ms[label].append(t)
                    fails += st != 0
        print(f"\nfull read, {mode} (ms), load average {os.getloadavg()[0]:.2f}, failed calls: {fails}")
        for label, *_ in configs:
            print(line(label, ms[label]))
        if fails:
            return 1

    tag = ("quick" if QUICK else "full") + ("-shellenv" if SHELL_ENV else "")
    with open(f"{S}/traces-{tag}.txt", "w") as f:
        for i, (label, exe, store, backend, lib) in enumerate(configs):
            e = dict(env_for(i, store, backend, lib), SECRETS_FAST_TRACE="1")
            p = subprocess.run([exe, "get", "DEMO_TOKEN"], env=e, input=ids[store], capture_output=True)
            f.write(f"--- {label}\n{p.stderr.decode(errors='replace').rstrip()}\n")
    print(f"\none traced warm read per design: traces-{tag}.txt")
    return 0


sys.exit(main())
