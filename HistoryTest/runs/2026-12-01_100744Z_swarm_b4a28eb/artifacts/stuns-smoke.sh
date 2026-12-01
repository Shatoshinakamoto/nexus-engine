#!/usr/bin/env bash
# Static musl build of nexus-stuns (as in deploy/nexus-stuns/Containerfile), then run it as UID 10001 with no
# capabilities and no-new-privs, answer one STUN request, and stop it with SIGTERM.
set -euo pipefail
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --locked -p nexus-swarm --bin nexus-stuns --target x86_64-unknown-linux-musl 2>&1 | tail -1
bin="$(mktemp -d)/nexus-stuns"
install -m 0555 target/x86_64-unknown-linux-musl/release/nexus-stuns "$bin"
file "$bin" | sed 's|^.*: ||'
err="$(mktemp)"
setpriv --reuid 10001 --regid 10001 --clear-groups --no-new-privs "$bin" serve --lab --listen 127.0.0.1:34781 --stats-every 1 2>"$err" &
pid=$!
sleep 1
echo "user: $(ps -o user= -p "$pid")"
grep CapEff "/proc/$pid/status"
python3 -c '
import socket,os,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1)
s.sendto(struct.pack(">HHI",1,0,0x2112A442)+os.urandom(12),("127.0.0.1",34781))
d,_=s.recvfrom(1500); print("answer bytes",len(d),"type",hex(struct.unpack(">H",d[:2])[0]))'
kill -TERM "$pid"; wait "$pid" || true
cat "$err"
