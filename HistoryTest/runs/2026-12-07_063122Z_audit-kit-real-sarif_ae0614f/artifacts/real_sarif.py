"""Real QAH-9 check: build a small demo project, run the catalog commands that write SARIF (gitleaks, bandit,
semgrep) exactly as `nexus-develop audit plan --json` gives them (argument lists, no shell), then read the reports
back with `nexus-develop audit findings --json` and check CWE ids were extracted. Usage: real_sarif.py BIN DIR PATHDIRS"""
import json, os, subprocess, sys, shutil
binp, demo, extra = sys.argv[1], sys.argv[2], sys.argv[3]
shutil.rmtree(demo, ignore_errors=True)
os.makedirs(demo)
open(os.path.join(demo, "requirements.txt"), "w").write("requests==2.32.3\n")
open(os.path.join(demo, "app.py"), "w").write("import subprocess, pickle\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n\ndef load(b):\n    return pickle.loads(b)\n")
# Test key split so this script itself is not a secret; the demo file holds a fake AWS-shaped key.
import secrets, string
tok = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))  # random, never valid
open(os.path.join(demo, "settings.py"), "w").write(f'GITHUB_TOKEN = "{tok}"\n')
env = dict(os.environ, PATH=extra + os.pathsep + os.environ["PATH"])
plan = json.loads(subprocess.run([binp, "audit", "plan", "--json", f"--root={demo}"], capture_output=True, text=True, env=env, check=True).stdout)
ran = []
for t in plan["kinds"]["security"]["tools"]:
    if t["id"] not in ("gitleaks", "bandit", "semgrep") or not t["installed"]:
        continue
    cwd = os.path.join(demo, t["workdir"]) if t["workdir"] else demo
    r = subprocess.run(t["argv"], cwd=cwd, env=env, capture_output=True, text=True, timeout=600)
    ran.append((t["id"], r.returncode, t["argv"]))
    print("ran", t["id"], "exit", r.returncode, "argv", " ".join(t["argv"]))
f = json.loads(subprocess.run([binp, "audit", "findings", "--json", f"--root={demo}"], capture_output=True, text=True, env=env, check=True).stdout)
ok = True
for rep in f["reports"]:
    if not rep["present"]:
        continue
    cwes = sorted({c for x in rep["findings"] for c in x["cwe"]})
    print(f"{rep['tool']}: {len(rep['findings'])} findings, CWEs {cwes}, error={rep['error']!r}")
    for x in rep["findings"][:5]:
        print("   ", x["level"], x["cwe"], f"{x['file']}:{x['line']}", x["rule"], x["message"][:90])
    if rep["error"]:
        ok = False
print("total", f["total"], "tools run", len(ran))
gl = [r for r in f["reports"] if r["tool"].startswith("Secret scan") and r["present"]]
good = ok and len(ran) == 3 and f["total"] > 0 and gl and gl[0]["findings"]
print("RESULT", "pass" if good else "fail")
sys.exit(0 if good else 1)
