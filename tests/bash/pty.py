"""Run a command on a pseudo-terminal and answer its prompts. Test helper.

    python3 -I pty.py ANSWER... -- CMD ARG...

Each time the output so far ends in a colon (a prompt), the next ANSWER is typed.
age reads a passphrase from the terminal and refuses a pipe, so this is the only way
to exercise the passphrase paths without a person. Prints what the command printed
and exits with its status.
"""
import os
import pty
import select
import sys
import time

i = sys.argv.index("--")
answers, cmd = sys.argv[1:i], sys.argv[i + 1:]
pid, fd = pty.fork()
if pid == 0:
    os.execvp(cmd[0], cmd)

out = b""
sent = 0
deadline = time.time() + 60
while time.time() < deadline:
    ready, _, _ = select.select([fd], [], [], 0.5)
    if fd not in ready:
        continue
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    out += data
    if sent < len(answers) and out.rstrip().endswith(b":"):
        os.write(fd, answers[sent].encode() + b"\n")
        sent += 1
        out += b" <answered>\n"

_, status = os.waitpid(pid, 0)
sys.stdout.write(out.decode(errors="replace"))
sys.exit(os.waitstatus_to_exitcode(status))
