"""Test driver: runs `nexus` on a pseudo-terminal and answers y to each [y/N] question, logging everything."""
import os, pty, sys, time, select
argv = sys.argv[2:]
log = open(sys.argv[1], "wb")
pid, fd = pty.fork()
if pid == 0:
    os.execv(argv[0], argv)
buf = b""
asked = 0
while True:
    r, _, _ = select.select([fd], [], [], 1800)
    if not r:
        break
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    log.write(chunk); log.flush()
    buf = (buf + chunk)[-4096:]
    while b"[y/N]" in buf:
        buf = buf.split(b"[y/N]", 1)[1]
        asked += 1
        os.write(fd, b"y\n")
_, st = os.waitpid(pid, 0)
log.write(f"\n[driver] questions answered yes: {asked}, exit {os.waitstatus_to_exitcode(st)}\n".encode())
sys.exit(0)
