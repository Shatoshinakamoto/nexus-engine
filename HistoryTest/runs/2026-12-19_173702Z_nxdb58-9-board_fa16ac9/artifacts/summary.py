"""NXDB-58.9 retest summary: paired pass@1 of blackboard modes vs best-of-N sampling on LCB set80 (public-test pick)."""
import json, math, random
A = "../nexus-engine/HistoryTest/runs/2026-12-13_085028Z_lcb-accuracy_ce82c54/results/res/"
def p(f): return {json.loads(l)["question_id"]: bool(json.loads(l).get("passed")) for l in open(f)}
def mcnemar(a, b):
    ao = sum(1 for q in a if a[q] and not b[q]); bo = sum(1 for q in a if b[q] and not a[q]); m = ao + bo
    return ao, bo, (min(1, 2 * sum(math.comb(m, i) for i in range(min(ao, bo) + 1)) / 2 ** m) if m else 1.0)
def ci(a, b):
    random.seed(0); qs = sorted(a); d = [a[q] - b[q] for q in qs]
    bs = sorted(sum(random.choice(d) for _ in qs) / len(qs) * 100 for _ in range(10000)); return [bs[250], bs[9750]]
arms = {"greedy": A + "g15-eval.jsonl", "best4 (greedy + 3 T=0.8, archived)": A + "b15-eval.jsonl",
        "best3 (greedy + 2 T=0.8)": "out/best3-eval.jsonl", "best2 (greedy + 1 T=0.8)": "out/b2-eval.jsonl",
        "board3 (greedy + edge/algo/tester)": "out/board3-eval.jsonl", "board2 (greedy + edge/algo)": "out/board2-eval.jsonl",
        "greedy + tester": "out/gt-eval.jsonl", "greedy + tester + 2 T=0.8": "out/mix-eval.jsonl"}
res = {k: p(v) for k, v in arms.items()}
out = {"problems": 80, "solved": {k: sum(v.values()) for k, v in res.items()}, "pairs": {}}
for x, y in [("board3 (greedy + edge/algo/tester)", "best4 (greedy + 3 T=0.8, archived)"),
             ("board2 (greedy + edge/algo)", "best3 (greedy + 2 T=0.8)"),
             ("greedy + tester", "best2 (greedy + 1 T=0.8)"),
             ("greedy + tester + 2 T=0.8", "best4 (greedy + 3 T=0.8, archived)")]:
    ao, bo, pm = mcnemar(res[x], res[y])
    out["pairs"][f"{x} vs {y}"] = {"diff_pts": (sum(res[x].values()) - sum(res[y].values())) / 80 * 100,
                                   "ci95": ci(res[x], res[y]), "only_first": ao, "only_second": bo, "mcnemar_p": round(pm, 4)}
out["usage"] = {k: {f: json.load(open(s))[f] for f in ("completion_tokens", "model_calls")}
                for k, s in [("board3", "out/board3-stats.json"), ("best4", A + "b15-stats.json"),
                             ("greedy+tester", "out/gt-stats.json"), ("best2", "out/b2-stats.json")]}
out["specialists_alone_on_64_greedy_fails"] = {r: sum(p(f"out/sp-{r}-eval.jsonl").values()) for r in ("edge", "algo", "tester")}
json.dump(out, open("out/summary.json", "w"), indent=1); print(json.dumps(out, indent=1))
