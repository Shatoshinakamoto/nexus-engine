"""
File: smoke_swm13.py (test harness for SWM-13, kept beside the run archive; not product code)

Purpose: smoke-test the nexus-stuns container image (nexus-stuns:swm13) on the rootless Podman machine
         `nexus-a` (disk on A:). Runs every check rootless, with a read-only root filesystem, all Linux
         capabilities dropped and no-new-privileges, then prints one PASS/FAIL line per check and a JSON summary.

Inputs:  the local image nexus-stuns:swm13; Podman connection name from NEXUS_PODMAN_CONNECTION (default nexus-a).
Outputs: stdout lines "PASS <check>" / "FAIL <check>: reason", final JSON line, exit 0 only if all checks pass.
Trust boundaries: talks only to 127.0.0.1 (published ports bound to loopback, never 0.0.0.0 on the host).

Security controls:
  - Containers run with --read-only, --cap-drop=ALL, --security-opt no-new-privileges (CIS Docker 5.3, 5.12, 5.25;
    NIST AC-6, CM-7).
  - Host port publishing is bound to 127.0.0.1 only, so nothing is exposed on the LAN (NIST SC-7).
  - Subprocesses are started with argument lists, never a shell (CWE-78).
  - The serve check with --lab is SECURITY-WARNING / INSECURE - DEV ONLY: lab mode answers loopback/private
    sources and is used here only because the probe comes from 127.0.0.1; a separate check confirms the default
    public mode ignores the same loopback probe.
  - Node identity output is a public key id; the private key never leaves the named volume.
Dependencies: Python 3 standard library only.
"""

import json
import os
import socket
import struct
import subprocess
import sys
import time

CONN = os.environ.get("NEXUS_PODMAN_CONNECTION", "nexus-a")
IMAGE = "nexus-stuns:swm13"
VOLUME = "swm13-state"
# SECURITY: the hardening flags every container in this test must carry.
HARDEN = ["--read-only", "--cap-drop=ALL", "--security-opt", "no-new-privileges"]

results = []


def podman(*args, timeout=120):
    """Run `podman --connection CONN args...` (argument list, no shell, CWE-78); return CompletedProcess."""
    return subprocess.run(["podman", "--connection", CONN, *args], capture_output=True, text=True, timeout=timeout)


def check(name, ok, detail=""):
    """Record and print one check result."""
    results.append({"check": name, "ok": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f": {detail}") + (f" ({detail})" if ok and detail else ""))
    sys.stdout.flush()


def stun_binding(port, timeout=2.0, tries=3):
    """Run the STUN Binding probe on the Podman VM's own loopback (where the published port lives).

    Why: on Windows, WSL NAT-mode localhost forwarding carries TCP only, so UDP sent to Windows 127.0.0.1 never
    reaches the VM (found in this run). The probe code (_probe_local, below) is sent as a fixed script over
    `podman machine ssh` stdin; only the integer port/timeout/tries are interpolated (CWE-78: no untrusted text).
    Returns 'ip:port' (XOR-MAPPED-ADDRESS), 'answered-without-xor-mapped-address', or None.
    """
    import inspect
    src = inspect.getsource(_probe_local) + f"\nprint(_probe_local({int(port)}, {float(timeout)}, {int(tries)}))\n"
    src = "import os, socket, struct\n" + src
    r = subprocess.run(["podman", "machine", "ssh", CONN, "python3 -"], input=src, capture_output=True, text=True,
                       timeout=60 + tries * timeout)
    out = r.stdout.strip().splitlines()
    val = out[-1] if out else "None"
    return None if val == "None" else val


def _probe_local(port, timeout=2.0, tries=3):
    """Send an RFC 5389 Binding request to 127.0.0.1:port; return the XOR-MAPPED-ADDRESS as 'ip:port' or None.

    Security: fixed-size request, response parsed with bounds checks; transaction id from os.urandom (CSPRNG).
    """
    magic = 0x2112A442
    for _ in range(tries):
        txid = os.urandom(12)
        req = struct.pack("!HHI", 0x0001, 0, magic) + txid
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(req, ("127.0.0.1", port))
            data, _ = s.recvfrom(2048)
        except (socket.timeout, ConnectionResetError, OSError):
            continue
        finally:
            s.close()
        if len(data) < 20:
            continue
        mtype, mlen, mcookie = struct.unpack("!HHI", data[:8])
        if mtype != 0x0101 or mcookie != magic or data[8:20] != txid:
            continue
        i, end = 20, min(len(data), 20 + mlen)
        while i + 4 <= end:
            atype, alen = struct.unpack("!HH", data[i:i + 4])
            val = data[i + 4:i + 4 + alen]
            if atype == 0x0020 and len(val) >= 8 and val[1] == 0x01:
                xport = struct.unpack("!H", val[2:4])[0] ^ (magic >> 16)
                xip = struct.unpack("!I", val[4:8])[0] ^ magic
                return f"{socket.inet_ntoa(struct.pack('!I', xip))}:{xport}"
            i += 4 + alen + ((4 - alen % 4) % 4)
        return "answered-without-xor-mapped-address"
    return None


def serve_container(name, extra):
    """Start a detached hardened serve container with STUN 3478 and relay 3479 published on 127.0.0.1."""
    podman("rm", "-f", name)
    return podman("run", "-d", "--name", name, *HARDEN,
                  "-v", f"{VOLUME}:/var/lib/nexus-stuns",
                  "-p", "127.0.0.1:3478:3478/udp", "-p", "127.0.0.1:3479:3479/udp",
                  IMAGE, "serve", "--listen", "0.0.0.0:3478",
                  "--relay-listen", "0.0.0.0:3479", "--key", "/var/lib/nexus-stuns/node.key", *extra)


def main():
    # 1. Image metadata: non-root numeric user, entrypoint.
    r = podman("image", "inspect", IMAGE, "--format", "{{.Config.User}}|{{json .Config.Entrypoint}}")
    user = r.stdout.strip().split("|")[0] if r.returncode == 0 else ""
    check("image-user-10001", user == "10001", f"Config.User={user!r}")

    # 2. `--help` (the binary has no --help flag: it prints usage and exits 1, which is the documented behaviour).
    r = podman("run", "--rm", *HARDEN, IMAGE, "--help")
    check("help-prints-usage", "usage:" in (r.stdout + r.stderr) and "nexus-stuns serve" in (r.stdout + r.stderr),
          f"exit={r.returncode}")

    # 3. identity into a named volume, twice: same node id proves the key persisted on the only writable path.
    podman("volume", "rm", "-f", VOLUME)
    ids = []
    for _ in range(2):
        r = podman("run", "--rm", *HARDEN, "-v", f"{VOLUME}:/var/lib/nexus-stuns", IMAGE,
                   "identity", "--key", "/var/lib/nexus-stuns/node.key")
        try:
            ids.append(json.loads(r.stdout.strip().splitlines()[-1])["node_id"])
        except (ValueError, IndexError, KeyError):
            ids.append(None)
            check("identity", False, (r.stderr or r.stdout).strip()[:200])
    check("identity-created-and-stable", ids[0] is not None and ids[0] == ids[1], f"node_id={ids[0]}")

    # 4. Root filesystem really read-only: identity with a key path outside the volume must fail.
    r = podman("run", "--rm", *HARDEN, IMAGE, "identity", "--key", "/tmp-not-writable.key")
    check("rootfs-read-only", r.returncode != 0, f"exit={r.returncode}")

    # 5. Public mode (default): a loopback probe must get no answer (public_only drops private/loopback sources).
    r = serve_container("swm13-public", [])
    check("serve-public-started", r.returncode == 0, (r.stderr or "").strip()[:200])
    time.sleep(3)
    got = stun_binding(3478, timeout=1.5, tries=2)
    check("public-mode-ignores-loopback", got is None, f"answer={got}")
    podman("rm", "-f", "swm13-public")

    # 6. Lab mode serve for ~20 s (SECURITY-WARNING: INSECURE - DEV ONLY, loopback-bound ports).
    r = serve_container("swm13-lab", ["--lab"])
    check("serve-lab-started", r.returncode == 0, (r.stderr or "").strip()[:200])
    time.sleep(3)
    t0 = time.time()
    answers = 0
    first = None
    while time.time() - t0 < 20:
        got = stun_binding(3478, timeout=1.0, tries=1)
        if got:
            answers += 1
            first = first or got
        time.sleep(1)
    check("stun-binding-answered", answers > 0, f"{answers} answers in 20 s (VM loopback); reflexive={first}")
    # Informational only (not a check): does Windows 127.0.0.1 UDP reach the VM? Expected "no" on WSL NAT mode.
    win = _probe_local(3478, timeout=1.0, tries=2)
    print(f"INFO windows-loopback-udp-reaches-vm: {'yes' if win else 'no'}")

    # 7. Process identity and privileges inside the running container.
    r = podman("top", "swm13-lab", "user", "uid", "capeff", "comm")
    lines = [ln.split() for ln in r.stdout.strip().splitlines()[1:]]
    uids = {ln[1] for ln in lines if len(ln) >= 2}
    check("process-uid-10001", uids == {"10001"}, f"uids={sorted(uids)}")
    caps = {ln[2] for ln in lines if len(ln) >= 3}
    check("no-effective-capabilities", caps <= {"none"}, f"capeff={sorted(caps)}")
    r = podman("inspect", "swm13-lab", "--format",
               "{{.HostConfig.ReadonlyRootfs}}|{{json .HostConfig.CapDrop}}|{{json .HostConfig.SecurityOpt}}")
    check("hardening-flags-applied", r.stdout.startswith("true|") and "no-new-privileges" in r.stdout,
          r.stdout.strip())

    # 8. Logs: listening event lists STUN and relay, then stop cleanly.
    r = podman("logs", "swm13-lab")
    listen = next((ln for ln in r.stderr.splitlines() + r.stdout.splitlines() if '"event":"listening"' in ln), "")
    check("listening-event-stun-and-relay", '"relay":{' in listen and "3478" in listen and "3479" in listen,
          listen[:300])
    r = podman("stop", "-t", "10", "swm13-lab")
    check("stops-cleanly", r.returncode == 0, (r.stderr or "").strip()[:200])
    podman("rm", "-f", "swm13-lab")
    podman("volume", "rm", "-f", VOLUME)

    passed = sum(1 for x in results if x["ok"])
    failed = len(results) - passed
    print(json.dumps({"passed": passed, "failed": failed, "checks": results}))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
