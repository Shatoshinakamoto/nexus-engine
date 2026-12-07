"""SWM-13 helper: send one STUN Binding request to each host:3478 given and say whether it answered.
Used only to find which server address a rootless Podman container can reach. Prints no addresses it learns."""
import os
import socket
import sys

for host in sys.argv[1:]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    # STUN Binding request header: type 0x0001, length 0, magic cookie, random 96-bit transaction id (CSPRNG).
    req = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + os.urandom(12)
    try:
        s.sendto(req, (host, 3478))
        d, _ = s.recvfrom(512)
        print(host, "answered", len(d), "bytes")
    except Exception as e:  # timeout or unreachable: report the kind only
        print(host, "no answer", type(e).__name__)
