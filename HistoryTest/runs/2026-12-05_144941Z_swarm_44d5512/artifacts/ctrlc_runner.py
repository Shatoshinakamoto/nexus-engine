"""Run a command, wait, then stop it with a real console control event, without touching the caller's console.

Usage: python ctrlc_runner.py [--event c|break] SECONDS STDERR_FILE STDOUT_FILE -- command args...

Purpose: test helper for SWM-13 (Windows clean stop of nexus-stuns). Not part of the product.
How:  the outer call re-launches itself in a new hidden console, so no event can reach the caller (for example the
      history_test.py recorder). The inner copy starts the command in that private console, waits SECONDS, then:
        --event c      CTRL_C_EVENT to the whole private console (the runner ignores Ctrl-C itself);
        --event break  CTRL_BREAK_EVENT to the command's own process group only (it is started with
                       CREATE_NEW_PROCESS_GROUP), so the runner is never hit.
      The command's exit code is appended to STDERR_FILE as "[runner] exit=N"; the runner exits 0 only when it is 0.
Security: runs only the command given on its own command line, no shell (list argv), bounded waits (15 s after the
      event, then kill). Inputs are the caller's own arguments; nothing from the network.
"""
import ctypes
import os
import subprocess
import sys
import time

argv = sys.argv[1:]
event = "c"
if argv and argv[0] == "--event":
    event, argv = argv[1], argv[2:]
if event not in ("c", "break"):
    sys.exit("--event must be c or break")

if os.environ.get("CTRLC_RUNNER_INNER") != "1":
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0  # SW_HIDE
    env = dict(os.environ, CTRLC_RUNNER_INNER="1")
    rc = subprocess.call([sys.executable] + sys.argv, env=env,
                         creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=si)
    with open(argv[1], "rb") as f:
        sys.stdout.write(f.read().decode(errors="replace"))
    sys.exit(rc)

secs = float(argv[0])
err_path, out_path = argv[1], argv[2]
cmd = argv[argv.index("--") + 1:]
k32 = ctypes.windll.kernel32
flags = subprocess.CREATE_NEW_PROCESS_GROUP if event == "break" else 0
with open(err_path, "wb") as err, open(out_path, "wb") as out:
    p = subprocess.Popen(cmd, stdout=out, stderr=err, stdin=subprocess.DEVNULL, creationflags=flags)
    time.sleep(secs)
    if event == "break":
        k32.GenerateConsoleCtrlEvent(1, p.pid)  # CTRL_BREAK_EVENT to the child's process group only
    else:
        k32.SetConsoleCtrlHandler(None, True)  # this runner ignores the Ctrl-C it sends
        k32.GenerateConsoleCtrlEvent(0, 0)      # CTRL_C_EVENT to every process on this private console
    try:
        rc = p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        rc = -1
with open(err_path, "ab") as err:
    err.write(f"\n[runner] event={event} exit={rc}\n".encode())
sys.exit(0 if rc == 0 else 1)
