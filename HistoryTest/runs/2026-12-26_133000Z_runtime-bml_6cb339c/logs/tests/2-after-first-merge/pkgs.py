"""Throwaway: cargo test for every workspace package except nexus-runtime, one after the other, as the workflow does,
with the workflow's skips; removes the test programs of a finished package so that the disk does not fill."""
import json, os, pathlib, re, shutil, subprocess, sys, time
root = "/home/user/wt-rustpin"; logs = pathlib.Path(sys.argv[1]); logs.mkdir(parents=True, exist_ok=True)
only = sys.argv[2:]
target = pathlib.Path(os.environ["CARGO_TARGET_DIR"]).resolve()
SK = "cap340_contrastive_decoding_on_a_real_model_pair cap358_confidence_colours_stream_from_a_real_model cap376_citation_entailment_on_a_real_nli_model cap382_orthogonal_advocate_slice_real_model swp_r10_evidence_check_rejects_the_bridge_and_accepts_the_answer".split()
skips = [a for s in SK for a in ("--skip", s)]
md = json.loads(subprocess.run(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=root, capture_output=True, text=True).stdout)
pkgs = only or [p["name"] for p in md["packages"] if p["name"] != "nexus-runtime"]
tot = [0, 0, 0]; bad = []
for p in pkgs:
    t = time.time(); base = ["cargo", "test", "-p", p, "--locked", "--no-fail-fast"]
    b = subprocess.run([*base, "--no-run", "--message-format=json"], cwd=root, capture_output=True, text=True)
    exes = [m["executable"] for l in b.stdout.splitlines() if l.startswith("{") for m in [json.loads(l)] if m.get("reason") == "compiler-artifact" and m.get("executable") and m["profile"]["test"]]
    t1 = time.time()
    r = subprocess.run([*base, "--", *skips], cwd=root, capture_output=True, text=True)
    (logs / f"{p}.log").write_text(r.stdout + "\n--- stderr\n" + r.stderr)
    c = [tuple(map(int, m)) for m in re.findall(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", r.stdout)]
    s = [sum(x) for x in zip(*c)] or [0, 0, 0]; tot = [a + b for a, b in zip(tot, s)]
    f = re.findall(r"^test (.+?) \.\.\. FAILED", r.stdout, re.M)
    if r.returncode: bad += [f"{p}: {x}" for x in (f or ["exit %d" % r.returncode])]
    print(f"{p}: build {t1-t:.0f}s run {time.time()-t1:.0f}s {s} code {r.returncode} {f}", flush=True)
    for e in exes:
        d = pathlib.Path(e).resolve().parent.parent
        if d.is_relative_to(target) and d.parent.name == p: shutil.rmtree(d, ignore_errors=True)
print("DONE", tot, "bad:", bad, flush=True)
