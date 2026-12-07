"""Test driver for `nexus --live`: runs it on a pseudo-terminal, answers y to each [y/N] question, and types one
line (argv[2]) into the FIRST streamed answer, 2 seconds after the stream starts. Logs everything to argv[1]."""
import os, pty, sys, time, select
log = open(sys.argv[1], "wb"); inject = sys.argv[2].encode() + b"\n"; argv = sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    os.execv(argv[0], argv)
buf = b""; asked = 0; sent = False; started = None
while True:
    r, _, _ = select.select([fd], [], [], 0.2)
    if started and not sent and time.time() - started > 2.0:
        os.write(fd, inject); sent = True
    if not r:
        continue
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    log.write(chunk); log.flush()
    buf = (buf + chunk)[-8192:]
    if started is None and b"(type while it answers" in buf:
        started = time.time()
    while b"[y/N]" in buf:
        buf = buf.split(b"[y/N]", 1)[1]; asked += 1; os.write(fd, b"y\n")
_, st = os.waitpid(pid, 0)
log.write(f"\n[driver] typed line sent: {sent}; questions answered yes: {asked}, exit {os.waitstatus_to_exitcode(st)}\n".encode())
