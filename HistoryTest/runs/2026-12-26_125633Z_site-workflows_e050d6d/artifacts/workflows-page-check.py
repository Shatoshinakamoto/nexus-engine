#!/usr/bin/env python3
"""Check the commands of the site guide 'Workflows and missions' against a real nexus-proxy.

Starts the proxy given as the first argument on a loopback port with an empty database in a temporary folder and a
random token, sends the requests of the page, and compares each status and the named fields with what the page says.
SECURITY: loopback only, token from `secrets`, never printed (CWE-532); nothing outside the temporary folder is written.
"""
import hashlib, json, os, secrets, subprocess, sys, tempfile, time, urllib.error, urllib.request

proxy, port = sys.argv[1], 21193
token = [REDACTED:secret]
base = f"http://127.0.0.1:{port}"
passed = failed = 0


def call(method, path, body=None, auth=True, extra=None):
    """Send one request; return (status, parsed body)."""
    headers = {"Content-Type": "application/json", **(extra or {})}
    if auth:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(base + path, method=method, headers=headers, data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            raw, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode("utf-8", "replace")


def expect(name, got, code, /, **fields):
    """Count one comparison and print the answer."""
    global passed, failed
    ok = got[0] == code and all(isinstance(got[1], dict) and got[1].get(k) == v for k, v in fields.items())
    passed, failed = passed + ok, failed + (not ok)
    print(("ok    " if ok else "FAIL  ") + name, got[0], json.dumps(got[1])[:420])
    return got[1]


def job(job_id, tasks):
    return {
        "schema_version": "1.0", "job_id": job_id, "tenant_id": "tenant:home", "owner_id": "user:me", "project_id": "project:notes",
        "created_at": "2026-12-26T09:00:00Z", "policy_snapshot_id": "policy:default", "requested_egress": "none",
        "budget": {"max_wall_time_ms": 600000}, "tasks": tasks,
    }


def task(task_id, *needs):
    return {"task_id": task_id, "kind": "files.read", "input_artifacts": [], "required_capabilities": [], "depends_on": list(needs), "budget": {"max_wall_time_ms": 60000}}


with tempfile.TemporaryDirectory() as tmp:
    env = {**os.environ, "NEXUS_MANAGEMENT_TOKEN": token}
    p = subprocess.Popen([proxy, "--port", str(port), "--db-path", os.path.join(tmp, "state.db")], env=env, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(base + "/health", timeout=1).close()
                break
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.1)
        print("== step workflow")
        r = expect("two read-only steps finish", call("POST", "/nexus/workflows/execute", {"session_id": "demo", "steps": [
            {"tool_name": "virtual:capability.find", "args": {"description": "check repository status"}},
            {"tool_name": "virtual:memory.recall", "args": {"query": "repository", "budget_tokens": 256}}]}, auth=False), 200, status="completed", completed_steps=2)
        expect("an unknown tool pauses the run", call("POST", "/nexus/workflows/execute", {"session_id": "demo", "steps": [
            {"tool_name": "virtual:capability.find", "args": {"description": "x"}}, {"tool_name": "delete_everything", "args": {}}]}, auth=False), 200, status="paused", completed_steps=1, paused_at_step=1)
        expect("a write step pauses in a sandboxed run", call("POST", "/nexus/workflows/execute", {"session_id": "demo", "sandboxed": True, "steps": [
            {"tool_name": "virtual:task.update", "args": {"subgoal_id": "a", "status": "completed"}}]}, auth=False), 200, status="paused", completed_steps=0)
        print("== job records")
        W = "/v1/nexus/workflows"
        expect("no token", call("POST", W, job("job:a", [task("task:read")]), auth=False), 401)
        expect("a web page from elsewhere", call("POST", W, job("job:a", [task("task:read")]), extra={"Origin": "https://evil.example"}), 403)
        expect("store a job", call("POST", W, job("job:a", [task("task:read")])), 202, status="queued", execution="persisted_only", task_count=1)
        expect("the same number again", call("POST", W, job("job:a", [task("task:read")])), 409)
        expect("a circle of tasks", call("POST", W, job("job:c", [task("task:x", "task:y"), task("task:y", "task:x")])), 400)
        expect("another tenant sees nothing", call("GET", W + "/job:a?tenant_id=tenant:other"), 404)
        c = expect("a worker takes the task", call("POST", W + "/job:a/tasks/task:read/claim", {"tenant_id": "tenant:home", "worker_id": "worker:1", "attempt_id": "attempt:1", "lease_id": "lease:1", "lease_ttl_ms": 60000, "event_id": "event:claim-1"}), 200, status="leased")
        expect("a second worker is refused", call("POST", W + "/job:a/tasks/task:read/claim", {"tenant_id": "tenant:home", "worker_id": "worker:2", "attempt_id": "attempt:2", "lease_id": "lease:2", "lease_ttl_ms": 60000, "event_id": "event:claim-2"}), 409)
        expect("the worker reports it done", call("POST", W + "/job:a/tasks/task:read/complete", {"tenant_id": "tenant:home", "worker_id": "worker:1", "attempt_id": "attempt:1", "lease_id": "lease:1", "succeeded": True, "event_id": "event:done-1"}), 200)
        expect("read the state", call("GET", W + "/job:a?tenant_id=tenant:home"), 200)
        expect("record a check", call("POST", W + "/job:a/verify", {"tenant_id": "tenant:home", "verification_id": "check:1", "task_id": "task:read", "outcome": "passed", "summary": "read by a person", "evidence_sha256": hashlib.sha256(b"proof").hexdigest(), "event_id": "event:check-1"}), 201)
        ev = expect("read the events", call("GET", W + "/job:a/events?tenant_id=tenant:home&after_sequence=0&limit=100"), 200)
        expect("cancel", call("POST", W + "/job:a/cancel", {"tenant_id": "tenant:home", "event_id": "event:cancel-1"}), 200)
        expect("cancel again", call("POST", W + "/job:a/cancel", {"tenant_id": "tenant:home", "event_id": "event:cancel-2"}), 409)
    finally:
        p.terminate()
        p.wait(timeout=10)
print(f"{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
