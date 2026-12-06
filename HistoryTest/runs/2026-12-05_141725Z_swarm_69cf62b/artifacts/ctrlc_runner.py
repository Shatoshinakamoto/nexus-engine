"""Run a command, wait, then stop it with a real Ctrl-C, without touching the caller's console.

Usage: python ctrlc_runner.py SECONDS STDERR_FILE STDOUT_FILE -- command args...
The outer call re-launches itself in a new hidden console; the inner copy starts the command there and sends
CTRL_C_EVENT to that console only. Used to stop nexus-stuns gracefully on Windows (it waits on tokio ctrl_c).
"""
import ctypes
import os
import subprocess
import sys
import time

if os.environ.get("CTRLC_RUNNER_INNER") != "1":
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0  # SW_HIDE
    env = dict(os.environ, CTRLC_RUNNER_INNER="1")
    rc = subprocess.call([sys.executable] + sys.argv, env=env,
                         creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=si)
    with open(sys.argv[2], "rb") as f:
        sys.stdout.write(f.read().decode(errors="replace"))
    sys.exit(rc)

secs = float(sys.argv[1])
err_path, out_path = sys.argv[2], sys.argv[3]
cmd = sys.argv[sys.argv.index("--") + 1:]
k32 = ctypes.windll.kernel32
with open(err_path, "wb") as err, open(out_path, "wb") as out:
    p = subprocess.Popen(cmd, stdout=out, stderr=err, stdin=subprocess.DEVNULL)
    time.sleep(secs)
    k32.SetConsoleCtrlHandler(None, True)  # this runner ignores the Ctrl-C it sends
    k32.GenerateConsoleCtrlEvent(0, 0)      # CTRL_C_EVENT to every process on this (private) console
    try:
        rc = p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = -1
with open(err_path, "ab") as err:
    err.write(f"\n[runner] exit={rc}\n".encode())
sys.exit(0 if rc == 0 else 1)
