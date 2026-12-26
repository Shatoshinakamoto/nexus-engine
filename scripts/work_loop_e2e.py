#!/usr/bin/env python3
"""
File: scripts/work_loop_e2e.py
Purpose: End-to-end check of `nexus-develop work` (CWF-10 / DEV-10, claude-rust/core/src/work_loop.rs) with a
         scripted OpenAI-compatible model on 127.0.0.1: a coordinator plans two items, two worker threads write the
         files in fresh contexts, the person-approved check fails once (a planted bug), the failure goes back, the
         second round passes, and the board items end done. The run's threads are on the project's board, and the chat
         the person made the coordinator keeps that role. Hostile writes (outside the folder, another item's file)
         are refused. A check that is not approved is never run.
Usage: python3 scripts/work_loop_e2e.py claude-rust/target/debug/nexus-develop
       python3 scripts/work_loop_e2e.py BINARY --real ENDPOINT MODEL   (a real local model on the same task; reports
       whether the check passed, how many rounds and calls; only the scripted run asserts every step)
Inputs / trust: the built binary; temporary folders only; the fake model listens on 127.0.0.1 only.
Outputs: JSON {passed, failed, checks} on stdout; exit 0 when every check passes.
Security: exercises CWE-22/CWE-73 (writes stay inside and on allowed names), approval digest gate (no unapproved
          command runs), and that worker prompts carry the coordinator's message with its trust label.
Dependencies: Python 3 standard library only.
"""
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading

CHECKS = []
PROMPTS = []


def check(name, ok, detail=""):
    CHECKS.append({"name": name, "ok": bool(ok), "detail": (detail if isinstance(detail, (dict, list)) else str(detail)[:600])})


PLAN = {"items": [
    {"title": "Arithmetic helpers", "files": ["calc.py"], "instructions": "add(a, b) and mul(a, b)."},
    {"title": "String helpers", "files": ["strutil.py"], "instructions": "reverse(s) returns s reversed."},
]}


def answer(system, user):
    """Scripted model: plan for the coordinator, files for workers (a planted bug fixed after a failed check)."""
    if "coordinator of a small software project" in system:
        if "Goal:\nFix lucky.py" in user:
            return json.dumps({"items": [{"title": "Lucky helper", "files": ["lucky.py"], "instructions": "g() returns 3."}]})
        if "Goal:\nFix stuck.py" in user:
            return json.dumps({"items": [{"title": "Stuck helper", "files": ["stuck.py"], "instructions": "f() returns 2."}]})
        if "Goal:\nRewrite long.py" in user:
            return json.dumps({"items": [{"title": "Long file rewrite", "files": ["long.py"], "instructions": "target() returns 2."}]})
        if "Goal:\nFix target in long.py" in user:
            return json.dumps({"items": [{"title": "Long file fix", "files": ["long.py"], "instructions": "target() returns 2."}]})
        return "Here is the plan:\n" + json.dumps(PLAN)
    if "Your item: Stuck helper" in user:
        # Repeats the same wrong file until told that nothing changed (AR-15 replay + note).
        if "exactly as they were" in user:
            return "FILE: stuck.py\n```python\ndef f():\n    return 2\n```\n"
        return "FILE: stuck.py\n```python\ndef f():\n    return 1\n```\n"
    if "Your item: Long file rewrite" in user:
        # Measured 2026-12-07: a real 1.5B worker shown only the outline answered with a tiny whole file.
        if "too long to rewrite whole" in user:
            return "EDIT: long.py\n```python\n<<<<<<< SEARCH\ndef target():\n    return 1\n=======\ndef target():\n    return 2\n>>>>>>> REPLACE\n```\n"
        return "FILE: long.py\n```python\ndef target():\n    return 2\n```\n"
    if "Your item: Long file fix" in user:
        if "too long to show whole" in user and "| def target():" in user:
            return "EDIT: long.py\n```python\n<<<<<<< SEARCH\ndef target():\n    return 1\n=======\ndef target():\n    return 2\n>>>>>>> REPLACE\n```\n"
        return "FILE: long.py\n```python\ndef target():\n    return 2\n```\n"  # would drop every other function
    if "Your item: Arithmetic helpers" in user:
        return ("FILE: calc.py\n```python\ndef add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n```\n"
                "FILE: ../escape.py\n```\nprint('out')\n```\nFILE: check.py\n```\nprint('ok')\n```\n")
    if "Your item: String helpers" in user:
        if "The project check failed" in user:
            return "FILE: strutil.py\n```python\ndef reverse(s):\n    return s[::-1]\n```\n"
        return "FILE: strutil.py\n```python\ndef reverse(s):\n    return s\n```\n"
    return "I do not know."


class Fake(http.server.BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802 (http.server API)
        n = int(self.headers.get("content-length", "0"))
        body = json.loads(self.rfile.read(min(n, 1 << 22)))
        system = body["messages"][0]["content"]
        user = body["messages"][1]["content"]
        PROMPTS.append({"system": system, "user": user, "temperature": body.get("temperature"), "seed": body.get("seed")})
        if "Your item: Lucky helper" in user:
            # ACC-1: greedy answers are wrong; the sampled candidate with seed ending in 2 (third answer) is right.
            right = body.get("seed") is not None and body["seed"] % 10 == 2
            out = json.dumps({"choices": [{"message": {"role": "assistant", "content":
                  "FILE: lucky.py\n```python\ndef g():\n    return %d\n```\n" % (3 if right else 0)}}]}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        out = json.dumps({"choices": [{"message": {"role": "assistant", "content": answer(system, user)}}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


def run(binary, data, *args):
    return subprocess.run([binary, f"--nexus-data-dir={data}", *args], capture_output=True, text=True, timeout=120)


def main():
    binary = os.path.abspath(sys.argv[1])
    real = sys.argv[2:3] == ["--real"]
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    endpoint = sys.argv[3] if real else f"http://127.0.0.1:{srv.server_address[1]}"
    model = sys.argv[4] if real else "scripted"
    tmp = tempfile.mkdtemp(prefix="nexus-work-e2e-")
    data, proj = os.path.join(tmp, "data"), os.path.join(tmp, "proj")
    os.makedirs(data)
    os.makedirs(proj)
    try:
        check_py = "from calc import add, mul\nfrom strutil import reverse\nassert add(2, 3) == 5\nassert mul(4, 5) == 20\nassert reverse('abc') == 'cba', 'reverse is wrong'\nprint('all good')\n"
        with open(os.path.join(proj, "check.py"), "w") as f:
            f.write(check_py)
        pj = json.loads(run(binary, data, "act", "projectCreate", json.dumps({"name": "Tiny"})).stdout)["value"]["id"]
        ck = json.loads(run(binary, data, "act", "checkAdd", json.dumps({"projectId": pj, "name": "check", "argv": ["python3", "check.py"]})).stdout)["value"]["id"]
        common = ["work", "--project", pj, "--check", ck, "--root", proj, "--goal", "Write calc.py and strutil.py so check.py passes.",
                  "--endpoint", endpoint, "--model", model, "--workers", "2", "--rounds", "3"]

        # Not approved: refused before any model call or command.
        r = run(binary, data, *common)
        check("unapproved check: refused, nothing run", r.returncode == 1 and "not approved" in r.stderr and not PROMPTS, r.stderr)

        # The person has a chat that coordinates the project; a run must leave it alone (NIST AC-6).
        chat = json.loads(run(binary, data, "act", "threadCreate", json.dumps({"projectId": pj, "title": "Main"})).stdout)["value"]["id"]
        run(binary, data, "coord", "act", "roleSet", json.dumps({"projectId": pj, "threadId": chat, "role": "coordinator"}))

        # The person approves the exact command (what the window's native dialog does): digest of argv + workdir.
        board_path = os.path.join(data, "develop", "board.json")
        board = json.load(open(board_path))
        digest = hashlib.sha256(b"python3\x00check.py\x00\x01").hexdigest()
        for c in board["checks"]:
            if c["id"] == ck:
                c["approvedDigest"] = digest
        json.dump(board, open(board_path, "w"))

        if real:
            r = subprocess.run([binary, f"--nexus-data-dir={data}", *common], capture_output=True, text=True, timeout=3600)
            rep = json.loads(r.stdout) if r.stdout.strip() else {}
            files = {n: open(os.path.join(proj, n)).read() for n in sorted(os.listdir(proj)) if n.endswith(".py")}
            check(f"real model {model}: check passed", r.returncode == 0 and rep.get("passed"), {"exit": r.returncode, "report": rep, "log": r.stderr[-1500:], "files": files})
            return finish(srv, tmp)
        r = run(binary, data, *common)
        rep = json.loads(r.stdout) if r.stdout.strip() else {}
        check("loop passes on round 2 after the failure goes back", r.returncode == 0 and rep.get("passed") and rep.get("rounds") == 2, [r.returncode, rep, r.stderr[-400:]])
        check("5 model calls: plan + 2 workers x 2 rounds", rep.get("modelCalls") == 5, rep.get("modelCalls"))
        check("hostile writes refused (outside, another file)", len(rep.get("refusedWrites", [])) == 4 and not os.path.exists(os.path.join(tmp, "escape.py"))
              and open(os.path.join(proj, "check.py")).read() == check_py, rep.get("refusedWrites"))
        worker_prompts = [p["user"] for p in PROMPTS if "worker thread" in p["system"]]
        check("worker prompts carry the coordinator's message with its trust label", all('trust="model"' in u and "Item " in u for u in worker_prompts[:2]), worker_prompts[0][:400] if worker_prompts else "")
        check("fresh context: a worker sees only its own item's files", all(("calc.py" in u) != ("strutil.py" in u.split("Current files:")[-1]) for u in worker_prompts), "")
        check("round 2 prompt carries the check failure as data", any("The project check failed" in u and "reverse is wrong" in u for u in worker_prompts), "")
        b = json.loads(run(binary, data, "show", "--json").stdout)
        items = [i for i in (b.get("items") or b.get("board", {}).get("items", [])) if i.get("projectId") == pj]
        check("board items done on check evidence", len(items) == 2 and all(i["state"] == "done" for i in items), [i.get("state") for i in items])
        c = json.loads(run(binary, data, "coord", "show", "--json").stdout)
        cv = c.get("coord", c)
        roles = [x for x in cv["roles"] if x["projectId"] == pj]
        mine = [x for x in roles if x["threadId"] != chat]
        check("the person's chat is still the coordinator; the run's three threads are workers and done",
              [x["threadId"] for x in roles if x["role"] == "coordinator"] == [chat] and len(mine) == 3
              and all(x["role"] == "worker" and x.get("status") == "done" for x in mine), [(x["role"], x.get("status")) for x in roles])
        threads = [t for t in (b.get("threads") or b.get("board", {}).get("threads", [])) if t.get("projectId") == pj and t["id"] != chat]
        check("the run's threads are on the board, workers below its own thread, closed, each item names its worker",
              sorted(t["id"] for t in threads) == sorted([rep.get("coordinator")] + rep.get("workers", []))
              and all(t["status"] == "done" and (t["id"] == rep.get("coordinator") or t.get("parentId") == rep.get("coordinator")) for t in threads)
              and sorted(i["threadIds"][0] for i in items if i.get("threadIds")) == sorted(rep.get("workers", [])),
              [[t["title"], t["status"], t.get("parentId")] for t in threads])

        def scenario(name, files, goal, rounds, *extra):
            d = os.path.join(tmp, name)
            os.makedirs(d)
            for fn, text in files.items():
                with open(os.path.join(d, fn), "w") as f:
                    f.write(text)
            p2 = json.loads(run(binary, data, "act", "projectCreate", json.dumps({"name": name})).stdout)["value"]["id"]
            c2 = json.loads(run(binary, data, "act", "checkAdd", json.dumps({"projectId": p2, "name": "check", "argv": ["python3", "check.py"]})).stdout)["value"]["id"]
            bd = json.load(open(board_path))
            for c in bd["checks"]:
                if c["id"] == c2:
                    c["approvedDigest"] = digest
            json.dump(bd, open(board_path, "w"))
            r2 = run(binary, data, "work", "--project", p2, "--check", c2, "--root", d, "--goal", goal, "--endpoint", endpoint,
                     "--model", model, "--workers", "1", "--rounds", str(rounds), *extra)
            return d, (json.loads(r2.stdout) if r2.stdout.strip() else {}), r2.stderr

        _, r2, log2 = scenario("stuck", {"check.py": "from stuck import f\nassert f() == 2\n"}, "Fix stuck.py so check.py passes.", 3)
        check("AR-15: an unchanged tree replays the check receipt, the worker is told, round 3 passes",
              r2.get("passed") and r2.get("rounds") == 3 and r2.get("checksReplayed") == 1 and "check result replayed" in log2, [r2, log2[-300:]])
        filler = "".join(f"def filler_{k}(x):\n    return x + {k}\n\n\n" for k in range(600)) + "def target():\n    return 1\n"
        d3, r3, log3 = scenario("long", {"long.py": filler, "check.py": "from long import target, filler_0, filler_599\nassert target() == 2 and filler_0(1) == 1 and filler_599(1) == 600\n"},
                                "Fix target in long.py so check.py passes.", 2)
        after = open(os.path.join(d3, "long.py")).read()
        check("DEV-10 delta repair: a long file is shown as outline + relevant part and fixed by one EDIT, the rest kept",
              r3.get("passed") and r3.get("rounds") == 1 and r3.get("editsApplied") == 1 and after == filler.replace("return 1\n", "return 2\n"), [r3, log3[-300:]])
        d4, r4, log4 = scenario("rewrite", {"long.py": filler, "check.py": "from long import target, filler_0, filler_599\nassert target() == 2 and filler_0(1) == 1 and filler_599(1) == 600\n"},
                                "Rewrite long.py so check.py passes.", 2)
        after4 = open(os.path.join(d4, "long.py")).read()
        check("DEV-10 delta repair: a whole rewrite of a file shown only as outline is refused, the worker is told, round 2 EDIT passes",
              r4.get("passed") and r4.get("rounds") == 2 and r4.get("editsApplied") == 1 and after4 == filler.replace("return 1\n", "return 2\n")
              and any("too long to rewrite whole" in w for w in r4.get("refusedWrites") or []), [r4, log4[-300:]])
        # ACC-1 (opt-in): with --candidates 3 one round is enough, the failing candidate is rolled back and the
        # passing one kept; without it the same scripted model never passes in one round.
        d5, r5, log5 = scenario("lucky-off", {"check.py": "from lucky import g\nassert g() == 3\n"}, "Fix lucky.py so check.py passes.", 1)
        check("ACC-1 off by default: one greedy round fails", not r5.get("passed") and r5.get("candidateCalls") == 0, [r5, log5[-300:]])
        n_before = len(PROMPTS)
        d6, r6, log6 = scenario("lucky-on", {"check.py": "from lucky import g\nassert g() == 3\n"}, "Fix lucky.py so check.py passes.", 1,
                                "--candidates", "3", "--candidate-temperature", "0.7")
        sampled = [p for p in PROMPTS[n_before:] if p.get("seed") is not None]
        check("ACC-1 --candidates 3: second extra candidate passes in round 1, kept on disk",
              r6.get("passed") and r6.get("rounds") == 1 and r6.get("candidateCalls") == 2 and r6.get("candidateWins") == 1
              and "return 3" in open(os.path.join(d6, "lucky.py")).read() and "candidate 3 check passed" in log6, [r6, log6[-400:]])
        check("ACC-1 candidates are sampled at the asked temperature with distinct seeds",
              len(sampled) == 2 and all(p["temperature"] == 0.7 for p in sampled) and len({p["seed"] for p in sampled}) == 2, sampled)
        r7 = run(binary, data, "work", "--project", pj, "--check", ck, "--root", d6, "--goal", "g", "--endpoint", endpoint,
                 "--model", model, "--candidates", "9")
        check("ACC-1 --candidates above 8 is refused (usage 2)", r7.returncode == 2 and "1..8" in r7.stderr, r7.stderr[-200:])
    finally:
        srv.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
    return finish(None, None)


def finish(srv, tmp):
    if srv:
        srv.shutdown()
    if tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    passed = sum(c["ok"] for c in CHECKS)
    print(json.dumps({"passed": passed, "failed": len(CHECKS) - passed, "checks": CHECKS}, indent=2))
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
