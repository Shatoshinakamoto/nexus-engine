"""CLI-6 test driver: runs `nexus` on a pseudo-terminal, answers y to each [y/N] question, and when the gateway holds a
call ("Approval: <32 hex>"), first approves it as the owner would in NEXUS Desktop (POST /v1/approvals/decide with the
approver token from the environment; the token is never logged)."""
import json, os, pty, re, select, sys, urllib.request
argv = sys.argv[2:]
log = open(sys.argv[1], "wb")
tok = os.environ.pop("NEXUS_MCP_APPROVER_TOKEN")
pid, fd = pty.fork()
if pid == 0:
    os.execv(argv[0], argv)
buf = b""
asked = approved = 0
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
    buf = (buf + chunk)[-8192:]
    while b"[y/N]" in buf:
        head, buf = buf.split(b"[y/N]", 1)
        m = re.search(rb"Approval: ([0-9a-f]{32})", head)
        if m:
            req = urllib.request.Request("http://127.0.0.1:11437/v1/approvals/decide", method="POST",
                data=json.dumps({"id": m.group(1).decode(), "decision": "approve"}).encode(),
                headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                log.write(f"\n[driver] owner approved held call: HTTP {resp.status}\n".encode())
            approved += 1
        asked += 1
        os.write(fd, b"y\n")
_, st = os.waitpid(pid, 0)
log.write(f"\n[driver] questions answered yes: {asked}, held calls approved: {approved}, exit {os.waitstatus_to_exitcode(st)}\n".encode())
