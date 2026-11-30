#!/usr/bin/env python3 -I
"""tests/real/production/_harness.py -- shared helpers for the W5 real-run scripts (TEST TOOLING, not shipped).

Purpose: start the release `nexus-runtime serve` binary on a loopback port with a private models dir and drive it over
HTTP exactly like the desktop apps do; print one JSON line per check ("RR-W5-xxx"); count failures; clean up.
Inputs: the nexus-runtime binary path, optional env (management token, state file path) given to `Server`.
Outputs: JSON lines on stdout, exit code 0 only when every check passed. A check can also be recorded as a FINDING
(`finding()`): a documented defect the product still has. Findings are printed, never counted as passes, and make the
exit code non-zero only when `--strict` is given.
Trust boundary: loopback only (NIST SC-7), temp dirs removed afterwards, no network, no secrets, urllib only, no shell
(CWE-78). Dependencies: Python standard library.
"""
import json, os, shutil, subprocess, sys, tempfile, time, urllib.request, urllib.error

_results = []   # pass/fail of normal checks
_findings = []  # defects the product still has (kept honest, not hidden)


class Server:
    """One throw-away runtime server process. Use as a context manager."""

    def __init__(self, binary, port, token=None, state_file=None, models_dir=None, extra_env=None, stderr_path=None):
        # stderr_path: optional file for the server's stderr (converter notes, integrity retries); discarded otherwise.
        self.stderr_path = stderr_path
        self._stderr = None
        self.binary, self.port, self.token = binary, port, token
        self.base = f"http://127.0.0.1:{port}"
        self.models_dir = models_dir or tempfile.mkdtemp(prefix="rr_w5_models_")
        self._own_dir = models_dir is None
        self.env = dict(os.environ)
        for k in ("NEXUS_MANAGEMENT_TOKEN", "NEXUS_RUNTIME_STATE_PATH"):
            self.env.pop(k, None)
        if token:
            self.env["NEXUS_MANAGEMENT_TOKEN"] = token
        if state_file:
            self.env["NEXUS_RUNTIME_STATE_PATH"] = state_file
        self.env.update(extra_env or {})
        self.proc = None

    def __enter__(self):
        # SECURITY: the log is opened exclusively (no overwrite of an existing file, CWE-73); it holds only the
        # server's own messages, which never echo prompts or secrets.
        self._stderr = open(self.stderr_path, "x") if self.stderr_path else None
        self.proc = subprocess.Popen(
            [self.binary, "serve", "--models-dir", self.models_dir, "--port", str(self.port)],
            stdout=subprocess.DEVNULL, stderr=self._stderr or subprocess.DEVNULL, env=self.env)
        for _ in range(150):
            try:
                urllib.request.urlopen(self.base + "/health", timeout=1)
                return self
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("server did not start")

    def __exit__(self, *a):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except Exception:
                self.proc.kill()
        if self._stderr:
            self._stderr.close()
        if self._own_dir:
            shutil.rmtree(self.models_dir, ignore_errors=True)

    def call(self, method, path, body=None, headers=None, token=True, raw=None, timeout=30):
        data = raw if raw is not None else (None if body is None else json.dumps(body).encode())
        h = {"content-type": "application/json"}
        if self.token and token:
            h["authorization"] = "Bearer " + self.token
        h.update(headers or {})
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                b = r.read()
                try:
                    return r.status, json.loads(b or b"{}")
                except Exception:
                    return r.status, {"raw": b[:300].decode("utf-8", "replace")}
        except urllib.error.HTTPError as e:
            b = e.read()
            try:
                return e.code, json.loads(b)
            except Exception:
                return e.code, {"raw": b[:300].decode("utf-8", "replace")}

    def wait_job(self, jid, secs=20):
        end, rec = time.time() + secs, {}
        while time.time() < end:
            _, j = self.call("GET", f"/v1/nexus/jobs/{jid}")
            rec = j.get("job", j)
            if rec.get("state") in ("failed", "completed", "cancelled", "succeeded"):
                return rec
            time.sleep(0.1)
        return rec


def check(tid, ok, detail=None):
    """Record one pass/fail check."""
    _results.append(bool(ok))
    print(json.dumps({"id": tid, "pass": bool(ok), "detail": detail}, default=str), flush=True)
    return bool(ok)


def finding(fid, severity, text, detail=None):
    """Record a defect the product still has. Printed as a FINDING line; not a pass."""
    _findings.append(fid)
    print(json.dumps({"id": fid, "finding": True, "severity": severity, "text": text, "detail": detail}, default=str),
          flush=True)


def finish(name):
    """Print the summary line and exit: 0 when no check failed (and, with --strict, no finding is open)."""
    failed = _results.count(False)
    print(json.dumps({"summary": name, "checks": len(_results), "failed": failed, "findings": len(_findings)}))
    strict = "--strict" in sys.argv
    sys.exit(1 if failed or (strict and _findings) else 0)
