#!/usr/bin/env python3
"""run-tty.py BINARY: `fastsecrets run --mask` in the foreground of a terminal.

A keyboard Ctrl-C reaches the command by itself (the terminal signals the whole
foreground group), so the filter must not send a second copy. Two checks on a
pseudo-terminal, with a throwaway key and store in a temp dir (dummy value only):
  1. a SIGINT sent with kill to the filter alone is NOT passed on there (this is what
     shows the filter knows it is in the foreground);
  2. a keyboard Ctrl-C ends the command, the filter returns the command's status, and
     the value the command printed is hidden.
The key and the store file are made by BINARY itself. Exit 0 when both hold.
"""
import os, pty, select, shutil, signal, subprocess, sys, tempfile, time

def main():
    binary = os.path.abspath(sys.argv[1])
    work = tempfile.mkdtemp(prefix="fastsecrets-tty.")
    try:
        os.makedirs(f"{work}/s/store")
        os.makedirs(f"{work}/s/recipients")
        env = {"HOME": work, "PATH": "/usr/bin:/bin", "FASTSECRETS_DIR": f"{work}/s", "FASTSECRETS_KEY": f"{work}/k.txt",
               "FASTSECRETS_STATE_DIR": f"{work}/state"}
        # A post-quantum file key and a store file, made by the binary.
        pub = subprocess.run([binary, "key", "new", "--file"], env=env, check=True, capture_output=True, text=True).stdout.strip()
        with open(f"{work}/s/recipients/a.txt", "w") as f:
            f.write(pub + "\n")
        subprocess.run([binary, "_encrypt", f"{work}/s/recipients/a.txt", f"{work}/s/store/a.env.age"], env=env,
                       input=b"TTY_DUMMY=tty-dummy-value-1\n", check=True)
        script = "trap 'echo got-int $TTY_DUMMY; exit 42' INT; echo ready; while :; do sleep 0.05; done"
        pid, fd = pty.fork()
        if pid == 0:
            os.execve(binary, [binary, "run", "--mask", "TTY_DUMMY", "--", "/bin/sh", "-c", script], env)
        seen = b""
        def read_until(word, secs):
            nonlocal seen
            end = time.time() + secs
            while word not in seen and time.time() < end:
                if select.select([fd], [], [], 0.05)[0]:
                    try:
                        seen += os.read(fd, 4096)
                    except OSError:
                        break
            return word in seen
        ok = True
        if not read_until(b"ready", 5):
            print("FAIL: the command did not start"); return 1
        os.kill(pid, signal.SIGINT)
        if read_until(b"got-int", 1.0):
            print("FAIL: in the foreground a SIGINT to the filter alone was passed on (a keyboard Ctrl-C would arrive twice)")
            ok = False
        else:
            os.write(fd, b"\x03")
            if not read_until(b"got-int", 5):
                print("FAIL: a keyboard Ctrl-C did not reach the command"); ok = False
        read_until(b"hid 1 secret", 2)
        _, status = os.waitpid(pid, 0)
        code = os.waitstatus_to_exitcode(status)
        if ok and code != 42:
            print(f"FAIL: exit status {code}, wanted the command's 42"); ok = False
        if b"tty-dummy-value-1" in seen or b"[secret:TTY_DUMMY]" not in seen:
            print("FAIL: the printed value was not hidden"); ok = False
        print("run-tty: ok" if ok else "run-tty: FAILED")
        return 0 if ok else 1
    finally:
        shutil.rmtree(work, ignore_errors=True)

sys.exit(main())
