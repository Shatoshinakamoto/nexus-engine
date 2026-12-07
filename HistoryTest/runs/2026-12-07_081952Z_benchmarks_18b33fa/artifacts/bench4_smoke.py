"""BENCH-4 smoke: the two Python harness writers produce standard files the archive reads."""
import importlib.util, json, os, sys, tempfile
root = sys.argv[1]
def load(name, path):
    s = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
nb = load("benchmark_native", os.path.join(root, "scripts", "benchmark-native.py"))
sb = load("sweep_bench", os.path.join(root, "tests", "real", "runtime", "sweep_bench.py"))
ba = load("bench_archive", os.path.join(root, "scripts", "bench_archive.py"))
with tempfile.TemporaryDirectory() as d:
    rep = {"models": [{"path": "/home/[REDACTED:username]/models/tiny.nexus", "summary": {"successful_full_length_trials": 3,
           "median_tokens_per_second": 20.5, "min_tokens_per_second": 19.0, "max_tokens_per_second": 21.0, "median_ttft_ms": 140.0}}]}
    p = os.path.join(d, "native.json"); nb.write_standard_metrics(nb.Path(p), rep, 64)
    rows = ba.file_metrics(p, "results/native.json")
    assert all("/home" not in r["context"] for r in rows), rows
    assert {r["name"] for r in rows} == {"tokens_out", "total_tokens_per_s", "total_tokens_per_s_min", "total_tokens_per_s_max", "ttft_ms"}, rows
    rows2 = [{"config": "full_k3", "correct": True, "prompt_tokens": 100, "generated_tokens": 10, "cycles": 2, "wall_s": 3.0},
             {"config": "full_k3", "correct": False, "prompt_tokens": 50, "generated_tokens": 6, "cycles": 4, "wall_s": 5.0}]
    q = os.path.join(d, "sweep.json"); sb.write_standard_metrics(sb.Path(q), rows2, ["full_k3", "missing"])
    got = {r["name"]: r["value"] for r in ba.file_metrics(q, "results/sweep.json")}
    assert got == {"correct_ratio": 0.5, "tokens_in": 75.0, "tokens_out": 8.0, "cycles": 3.0, "wall_s": 4.0}, got
print("BENCH4-PY-SMOKE-OK")
