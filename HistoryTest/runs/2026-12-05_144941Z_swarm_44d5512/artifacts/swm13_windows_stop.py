"""SWM-13 PC check: build the release nexus-stuns, then stop it once with Ctrl-Break and once with Ctrl-C.

Usage: python swm13_windows_stop.py RUNNER LOGDIR KEYFILE   (run from the repository root; CARGO_TARGET_DIR set)
Passes only when the build succeeds and both stops print the `stopped` JSON line and exit 0.
Security: list argv only (no shell); loopback lab listeners only; bounded waits inside the runner.
"""
import os
import subprocess
import sys

runner, logdir, key = sys.argv[1:4]
target = os.environ["CARGO_TARGET_DIR"]
exe = os.path.join(target, "release", "nexus-stuns.exe")
ok = True

print("== build: cargo build -p nexus-swarm --bin nexus-stuns --release", flush=True)
b = subprocess.run(["cargo", "build", "-p", "nexus-swarm", "--bin", "nexus-stuns", "--release"])
if b.returncode != 0:
    print(f"build FAILED rc={b.returncode}")
    sys.exit(1)

for ev in ("break", "c"):
    err = os.path.join(logdir, f"stop-{ev}.stderr.log")
    out = os.path.join(logdir, f"stop-{ev}.stdout.log")
    print(f"== stop with {'Ctrl-Break' if ev == 'break' else 'Ctrl-C'}", flush=True)
    r = subprocess.run([sys.executable, runner, "--event", ev, "5", err, out, "--", exe, "serve", "--lab",
                        "--listen", "127.0.0.1:0", "--relay-listen", "127.0.0.1:0", "--key", key],
                       capture_output=True, text=True)
    print(r.stdout, flush=True)
    stopped = '"event":"stopped"' in r.stdout
    result = "ok" if (r.returncode == 0 and stopped) else "FAILED"
    print(f"test stop_{ev} ... {result}", flush=True)
    ok = ok and result == "ok"

sys.exit(0 if ok else 1)
