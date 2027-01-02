"""OMS-E6 study: the `nexus` agent with and without its file checkers, same tasks, several runs.

The "off" arm is a local, uncommitted build switch (NEXUS_E6_OFF) that skips written_files_clean; everything
else is identical. Verdicts come from `nexus check` (broken) and a per-task assertion (correct), never the model.
Inputs: fixed fixtures below (no untrusted input). Output: one JSON line per run. Runs in a throwaway folder per run.
"""
import json, os, shutil, subprocess, sys, tempfile, time

SHEET = """// Disk use of the model folder.
const Budget = 100GB

sheet Models

Model : Text
Size  : Number GB
Count : Number
Total : Number GB

| Model | Size | Count | Total |
| --- | --- | --- | --- |
| small | 2 | 3 | * |
| large | 20 | 1 | * |

Total := Size * Count

sheet Result

| Label | Value |
| --- | --- |
| All models | = Models.Total.sum() |
"""
CONF = '{\n  "name": "demo",\n  "port": 8080,\n  "debug": true,\n  "tags": ["a", "b"],\n  "limits": {"users": 10, "files": 100}\n}\n'
RET = '{\n  "profile": {"mode": "full", "slices_per_cycle": 3, "confirm": true},\n  "allow_model_defaults": true\n}\n'
YML = "name: build\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make test\n"

def J(t): return json.loads(t)
def Y(t):
    import yaml
    return yaml.safe_load(t)

# (id, file, start text, request, assertion on the new text)
TASKS = [
 ("nxs-row", "disk.nxs", SHEET, "Add a model named medium, 8 GB, count 2, to the Models table in @disk.nxs.", lambda t: "medium" in t and t.count("| medium") == 1),
 ("nxs-col", "disk.nxs", SHEET, "Add a column Spare to the Models sheet in @disk.nxs that is Budget minus Total, in GB.", lambda t: "Spare" in t and "Spare :=" in t),
 ("nxs-result", "disk.nxs", SHEET, "In @disk.nxs add a row to the Result sheet labelled Model count that counts the copies: the sum of Models.Count.", lambda t: "Models.Count.sum()" in t),
 ("nxs-budget", "disk.nxs", SHEET, "Raise the Budget constant in @disk.nxs to 250 GB and change the count of the small model to 5.", lambda t: "250GB" in t.replace(" ", "") and "| small | 2 | 5 |" in t),
 ("json-key", "config.json", CONF, "In @config.json add a key \"timeout\" with the value 30 inside \"limits\".", lambda t: J(t)["limits"]["timeout"] == 30 and J(t)["limits"]["users"] == 10),
 ("json-list", "config.json", CONF, "In @config.json add the tag \"c\" to the tags list and set debug to false.", lambda t: J(t)["tags"] == ["a", "b", "c"] and J(t)["debug"] is False),
 ("json-move", "config.json", CONF, "In @config.json move \"port\" into a new object \"server\" that also has \"host\": \"127.0.0.1\".", lambda t: J(t)["server"] == {"port": 8080, "host": "127.0.0.1"} and "port" not in J(t)),
 ("ret-mode", "retrieval-settings.json", RET, "Change the sweep mode in @retrieval-settings.json to incremental and set confirm to false.", lambda t: J(t)["profile"]["mode"] == "incremental" and J(t)["profile"]["confirm"] is False),
 ("ret-cycles", "retrieval-settings.json", RET, "Set @retrieval-settings.json to run in cycles mode with 4 cycles.", lambda t: J(t)["profile"]["mode"] == "cycles" and J(t)["profile"]["cycles"] == 4),
 ("ret-until", "retrieval-settings.json", RET, "Make @retrieval-settings.json sweep until the question is answered, with 5 slices per cycle.", lambda t: J(t)["profile"]["mode"] == "until_answered" and J(t)["profile"]["slices_per_cycle"] == 5),
 ("yaml-step", "ci.yml", YML, "In @ci.yml add a second step that runs: make lint", lambda t: [s["run"] for s in Y(t)["jobs"]["test"]["steps"]] == ["make test", "make lint"]),
 ("yaml-job", "ci.yml", YML, "In @ci.yml add a job named docs that runs on ubuntu-latest with one step running: make docs", lambda t: Y(t)["jobs"]["docs"]["steps"][0]["run"] == "make docs" and "test" in Y(t)["jobs"]),
]

def one(nexus, url, model, task, arm, rep):
    tid, name, start, ask, good = task
    d = tempfile.mkdtemp(prefix="e6-")
    try:
        open(os.path.join(d, name), "w").write(start)
        env = dict(os.environ, HOME=d + "-home")
        os.makedirs(env["HOME"], exist_ok=True)
        if arm == "off":
            env["NEXUS_E6_OFF"] = "1"
        cmd = [nexus, "--endpoint", url, "--model", model, "--mode", "auto-edit", "--root", d,
               "--max-steps", "8", ask]
        t0 = time.time()
        try:
            p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=900, stdin=subprocess.DEVNULL)
            code, log = p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            code, log = -1, "timeout"
        text = open(os.path.join(d, name), errors="replace").read() if os.path.exists(os.path.join(d, name)) else ""
        broken = subprocess.run([nexus, "check", os.path.join(d, name)], env=env, capture_output=True).returncode != 0
        try:
            correct = bool(good(text)) and not broken
        except Exception:
            correct = False
        return {"task": tid, "arm": arm, "run": rep, "exit": code, "changed": text != start, "broken": broken,
                "correct": correct, "seconds": round(time.time() - t0, 1), "log": log[-6000:], "file": text[:4000]}
    finally:
        shutil.rmtree(d, ignore_errors=True)
        shutil.rmtree(d + "-home", ignore_errors=True)

if __name__ == "__main__":
    nexus, url, model, out, runs = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], int(sys.argv[5])
    with open(out, "a") as f:
        for rep in range(1, runs + 1):
            for task in TASKS:
                for arm in ("on", "off"):  # paired: both arms of a task run next to each other
                    r = one(nexus, url, model, task, arm, rep)
                    f.write(json.dumps(r) + "\n"); f.flush()
                    print(rep, r["task"], arm, "broken" if r["broken"] else "ok", "correct" if r["correct"] else "-", r["seconds"], flush=True)
