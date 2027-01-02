import json, collections
R=[json.loads(l) for l in open("/tmp/e6/runs.jsonl")]
S=[r for r in R if r["run"]==1]+[json.loads(l) for l in open("/tmp/e6/variants.jsonl")]
for arm in ("on","off"):
    a=[r for r in S if r["arm"]==arm]
    print(arm,len(a),"broken",sum(r["broken"] for r in a),"done_and_broken",sum(r["broken"] and r["exit"]==0 for r in a),"correct",sum(r["correct"] for r in a),"unchanged",sum(not r["changed"] for r in a),"mean_s",round(sum(r["seconds"] for r in a)/len(a),1))
    print("   by wording broken",[sum(r["broken"] for r in a if r["run"]==k) for k in (1,"A","B")],"correct",[sum(r["correct"] for r in a if r["run"]==k) for k in (1,"A","B")])
    print("   broken",collections.Counter(r["task"] for r in a if r["broken"]))
key=lambda r:(r["task"],r["run"])
on={key(r):r for r in S if r["arm"]=="on"}; off={key(r):r for r in S if r["arm"]=="off"}
print("pairs off-broken on-ok",sum(off[k]["broken"] and not on[k]["broken"] for k in on),"on-broken off-ok",sum(on[k]["broken"] and not off[k]["broken"] for k in on))
print("pairs on-correct off-not",sum(on[k]["correct"] and not off[k]["correct"] for k in on),"off-correct on-not",sum(off[k]["correct"] and not on[k]["correct"] for k in on))
