#!/usr/bin/env python3
"""NXLLM N9 exit gate: measured "tune for my device" trials on a real model.

Purpose: the N9/M9 exit gate asks that "repeated end-to-end trials choose a configuration that meets an explicit
throughput target and quality/resource budgets on a supported test machine, and a deliberately infeasible target
is rejected with an evidence-based explanation". The runtime's `/v1/nexus/tune-for-device` is analytic (a
roofline over the model size); on its own it can recommend modes the model cannot run. This harness keeps the
analytic plan as a preflight and then *measures* every runnable candidate before choosing.

How it works:
1. Preflight: start `nexus-runtime serve` (loopback, management token) and ask `/v1/nexus/tune-for-device` for the
   target and for a deliberately infeasible target (default 600B @ 100 tok/s); both answers are saved.
2. Candidates actually runnable by the native runtime: the source GGUF as-is and `nexus-ollama compile --policy P`
   for each policy (default q8_0, q4_0, ternary-hybrid), each with NEXUS_MATVEC_THREADS in --threads.
3. Quality: `nexus-runtime nxn perplexity` once per file (deterministic) vs the source GGUF.
   Resources: peak RSS of each decode run (os.wait4). Speed: decode tok/s (TTFT excluded), median of --reps.
4. Choice (per trial): among candidates with ppl delta <= --max-ppl-delta-pct, peak RSS <= --max-rss-mib and
   decode tok/s >= --target-tps, the lowest perplexity wins; ties go to speeds within 10% of the fastest, then the
   smallest peak RSS (deterministic: noise cannot flip the choice). Then a confirmation run of the chosen
   candidate must meet the target again. --trials independent trials (speeds re-measured each time).
5. Infeasible: the analytic 600B@100 answer must be NOT_FEASIBLE with bottleneck text, and the measured chooser
   must reject --infeasible-tps on this model, quoting the best measured speed.

Inputs: a local GGUF, the two binaries, an evaluation text (trusted local files). Outputs: --out JSON + Markdown.
Only file names, never full paths, are written (CWE-200).

Security: child processes get argument lists, never a shell (CWE-78), and timeouts (CWE-400); numeric options are
range-checked (CWE-20); the server listens on 127.0.0.1 with a random management token from `secrets`
(CSPRNG, CWE-330) that is never written to the report; output files are created new (CWE-73).

Dependencies: Python 3 standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import statistics
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

SPEED_TIE = 0.10  # speeds within 10% of the fastest count as a tie (cloud run-to-run spread ~5-8%)
PROMPT = "Write a short story about a lighthouse keeper who finds a message in a bottle."


def sh(args: list[str], env: dict | None = None, timeout: int = 3600) -> str:
    """Run a child (argument list, no shell, bounded time); return stdout or raise."""
    r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"{Path(args[0]).name} failed ({r.returncode}): {r.stderr.strip()[-400:]}")
    return r.stdout


def run_with_rss(args: list[str], env: dict, timeout: int = 1800) -> tuple[str, float]:
    """Runs a child and returns (stdout, peak RSS MiB) from os.wait4 (Linux ru_maxrss is KiB)."""
    with tempfile.TemporaryFile() as out:
        p = subprocess.Popen(args, stdout=out, stderr=subprocess.DEVNULL, env=env)
        t0 = time.time()
        while True:
            pid, status, ru = os.wait4(p.pid, os.WNOHANG)
            if pid:
                break
            if time.time() - t0 > timeout:
                p.kill()
                raise RuntimeError("timeout")
            time.sleep(0.05)
        p.returncode = os.waitstatus_to_exitcode(status)
        if p.returncode != 0:
            raise RuntimeError(f"{Path(args[0]).name} failed ({p.returncode})")
        out.seek(0)
        return out.read().decode(), ru.ru_maxrss / 1024.0


def decode(rt: Path, model: Path, threads: int, tokens: int, reps: int) -> dict:
    """Median decode tok/s (TTFT excluded) and the largest peak RSS over `reps` greedy runs."""
    env = dict(os.environ, NEXUS_MATVEC_THREADS=str(threads))
    rates, rss = [], []
    for _ in range(reps):
        txt, mib = run_with_rss([str(rt), "run", str(model), "--prompt", PROMPT, "--max-tokens", str(tokens),
                                 "--temp", "0", "--json"], env)
        d = json.loads(txt)
        span = (float(d["total_ms"]) - float(d["ttft_ms"])) / 1000.0
        rates.append((int(d["generated_tokens"]) - 1) / span if span > 0 else 0.0)
        rss.append(mib)
    return {"decode_tok_s": round(statistics.median(rates), 2), "runs": [round(r, 2) for r in rates],
            "peak_rss_mib": round(max(rss), 1)}


def tune_api(rt: Path, port: int, bodies: list[dict]) -> list[dict]:
    """Starts a loopback runtime server and returns its tune-for-device plans for each body."""
    token = secrets.token_urlsafe(32)  # SECURITY: CSPRNG token, never written out (CWE-330, CWE-532)
    with tempfile.TemporaryDirectory() as models:
        env = dict(os.environ, NEXUS_MANAGEMENT_TOKEN=token)
        srv = subprocess.Popen([str(rt), "serve", "--models-dir", models, "--host", "127.0.0.1", "--port", str(port)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        try:
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2)
                    break
                except OSError:
                    time.sleep(1)
            plans = []
            for b in bodies:
                req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/nexus/tune-for-device",
                                             data=json.dumps(b).encode(), method="POST",
                                             headers={"Content-Type": "application/json",
                                                      "Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req, timeout=60) as r:
                    plans.append(json.loads(r.read())["plan"])
            return plans
        finally:
            srv.terminate()
            srv.wait(timeout=30)


def summarise_plan(p: dict) -> dict:
    """The parts of an analytic plan the report shows."""
    r = p.get("recommended") or {}
    return {"verdict": p["verdict"], "bottlenecks": p.get("bottlenecks", []),
            "dram_bandwidth_mb_s": p.get("dram_bandwidth_mb_s"), "dram_bandwidth_source": p.get("dram_bandwidth_source"),
            "recommended": {"mode": r.get("mode"), "tier": r.get("tier"),
                            "analytic_optimistic_tps_bound": r.get("analytic_optimistic_tps_bound"),
                            "quant_policy": (r.get("profile") or {}).get("quant_policy")} if r else None}


def choose(cands: list[dict], target: float, max_delta: float, max_rss: float) -> tuple[dict | None, list[str]]:
    """Picks the lowest-perplexity candidate inside every budget; returns it and the reasons others failed."""
    ok, why = [], []
    for c in cands:
        fails = []
        if c["ppl_delta_pct"] > max_delta:
            fails.append(f"quality: ppl +{c['ppl_delta_pct']}% > +{max_delta}%")
        if c["peak_rss_mib"] > max_rss:
            fails.append(f"memory: {c['peak_rss_mib']} MiB > {max_rss} MiB")
        if c["decode_tok_s"] < target:
            fails.append(f"speed: {c['decode_tok_s']} tok/s < {target}")
        (why.append(f"{c['name']}: " + "; ".join(fails)) if fails else ok.append(c))
    if not ok:
        return None, why
    # Deterministic tie rule (2026-12-08, after run 122509Z): among candidates with the lowest perplexity, speeds
    # within SPEED_TIE of the fastest are treated as equal (measurement noise), and the smallest peak memory wins,
    # then the name. Raw speed alone let noise flip between a GGUF and its lossless q8_0 copy.
    best_ppl = min(c["perplexity"] for c in ok)
    tied = [c for c in ok if c["perplexity"] <= best_ppl * (1 + 1e-6)]
    top = max(c["decode_tok_s"] for c in tied)
    fast = [c for c in tied if c["decode_tok_s"] >= top * (1 - SPEED_TIE)]
    fast.sort(key=lambda c: (c["peak_rss_mib"], c["name"]))
    return fast[0], why


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gguf", type=Path, required=True)
    ap.add_argument("--runtime", type=Path, required=True)
    ap.add_argument("--ollama", type=Path, required=True)
    ap.add_argument("--text", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True, help="output folder (created; must not exist)")
    ap.add_argument("--policies", nargs="+", default=["q8_0", "q4_0", "ternary-hybrid"])
    ap.add_argument("--threads", type=int, nargs="+", default=[2, 4])
    ap.add_argument("--target-tps", type=float, required=True)
    ap.add_argument("--max-ppl-delta-pct", type=float, default=5.0)
    ap.add_argument("--max-rss-mib", type=float, default=4096)
    ap.add_argument("--trials", type=int, default=3)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--decode-tokens", type=int, default=48)
    ap.add_argument("--ppl-tokens", type=int, default=512)
    ap.add_argument("--infeasible-tps", type=float, default=1000.0)
    ap.add_argument("--port", type=int, default=48910)
    a = ap.parse_args()
    # SECURITY: range checks on every number (CWE-20, CWE-400).
    if not (0 < a.target_tps <= 10000 and 0 <= a.max_ppl_delta_pct <= 1000 and 64 <= a.max_rss_mib <= 1 << 22
            and 1 <= a.trials <= 10 and 1 <= a.reps <= 10 and 8 <= a.decode_tokens <= 512
            and 64 <= a.ppl_tokens <= 8192 and 1024 <= a.port <= 65535 and all(1 <= t <= 64 for t in a.threads)):
        ap.error("argument out of range")
    a.out.mkdir(parents=True, exist_ok=False)
    size_b = a.gguf.stat().st_size / 1e9  # bytes of a Q8_0 file ~ parameters; recorded as an estimate
    t0 = time.time()
    plans = tune_api(a.runtime, a.port, [
        {"model_size_b": round(size_b, 3), "target_tps": a.target_tps, "min_context_tokens": 2048},
        {"model_size_b": 600.0, "target_tps": 100.0, "min_context_tokens": 2048},
    ])
    report = {"model": a.gguf.name, "target_tps": a.target_tps, "max_ppl_delta_pct": a.max_ppl_delta_pct,
              "max_rss_mib": a.max_rss_mib, "threads": a.threads, "policies": a.policies,
              "analytic_target": summarise_plan(plans[0]), "analytic_infeasible_600b_100tps": summarise_plan(plans[1])}
    with tempfile.TemporaryDirectory() as tmp:
        files = {"source": a.gguf}
        for pol in a.policies:
            out = Path(tmp) / f"m-{pol}.nexus"
            sh([str(a.ollama), "compile", str(a.gguf), "-o", str(out), "--policy", pol])
            files[pol] = out
        base = json.loads(sh([str(a.runtime), "nxn", "perplexity", "--model", str(a.gguf), "--text", str(a.text),
                              "--max-tokens", str(a.ppl_tokens)]))["perplexity"]
        ppl = {"source": base}
        for pol in a.policies:
            ppl[pol] = json.loads(sh([str(a.runtime), "nxn", "perplexity", "--model", str(files[pol]), "--text",
                                      str(a.text), "--max-tokens", str(a.ppl_tokens)]))["perplexity"]
        report["perplexity"] = {k: round(v, 4) for k, v in ppl.items()}
        trials = []
        for t in range(a.trials):
            cands = []
            for name, f in files.items():
                for th in a.threads:
                    d = decode(a.runtime, f, th, a.decode_tokens, a.reps)
                    cands.append({"name": f"{name} threads={th}", "policy": name, "threads": th,
                                  "perplexity": round(ppl[name], 4),
                                  "ppl_delta_pct": round(100 * (ppl[name] / base - 1), 2), **d})
            pick, why = choose(cands, a.target_tps, a.max_ppl_delta_pct, a.max_rss_mib)
            confirm = decode(a.runtime, files[pick["policy"]], pick["threads"], a.decode_tokens, a.reps) if pick else None
            impossible, why_imp = choose(cands, a.infeasible_tps, a.max_ppl_delta_pct, a.max_rss_mib)
            best = max(cands, key=lambda c: c["decode_tok_s"])
            trials.append({
                "trial": t + 1, "candidates": cands,
                "chosen": pick["name"] if pick else None, "rejected": why,
                "confirm": confirm, "confirm_meets_target": bool(confirm and confirm["decode_tok_s"] >= a.target_tps),
                "infeasible_target_tps": a.infeasible_tps, "infeasible_rejected": impossible is None,
                "infeasible_explanation": f"NOT_FEASIBLE_ON_THIS_PROFILE: best measured {best['decode_tok_s']} tok/s "
                                          f"({best['name']}) < {a.infeasible_tps} tok/s target" if impossible is None else None,
            })
            print(json.dumps({k: trials[-1][k] for k in ("trial", "chosen", "confirm_meets_target", "infeasible_rejected")}), flush=True)
    chosen = {t["chosen"] for t in trials}
    report["trials"] = trials
    report["seconds"] = round(time.time() - t0, 1)
    report["gate"] = {
        "every_trial_chose": all(t["chosen"] for t in trials),
        "every_confirmation_met_target": all(t["confirm_meets_target"] for t in trials),
        "same_choice_every_trial": len(chosen) == 1,
        "measured_infeasible_rejected": all(t["infeasible_rejected"] for t in trials),
        "analytic_600b_rejected": report["analytic_infeasible_600b_100tps"]["verdict"] == "NOT_FEASIBLE_ON_THIS_PROFILE"
                                  and bool(report["analytic_infeasible_600b_100tps"]["bottlenecks"]),
    }
    report["gate"]["pass"] = all(report["gate"].values())
    (a.out / "n9-measured-tune.json").write_text(json.dumps(report, indent=2))
    lines = [f"# N9 measured tune: `{a.gguf.name}`", "",
             f"Target {a.target_tps} tok/s, quality budget +{a.max_ppl_delta_pct}% perplexity, memory budget "
             f"{a.max_rss_mib} MiB peak RSS; {a.trials} trials x {a.reps} reps of {a.decode_tokens} tokens.", "",
             "| Trial | Chosen | Confirm tok/s | Infeasible target rejected |", "|---|---|---|---|"]
    for t in trials:
        lines.append(f"| {t['trial']} | {t['chosen']} | {t['confirm']['decode_tok_s'] if t['confirm'] else '-'} | "
                     f"{t['infeasible_explanation'] or 'NO'} |")
    lines += ["", "| Candidate (trial 1) | ppl | delta % | tok/s | peak RSS MiB |", "|---|---|---|---|---|"]
    for c in trials[0]["candidates"]:
        lines.append(f"| {c['name']} | {c['perplexity']} | {c['ppl_delta_pct']} | {c['decode_tok_s']} | {c['peak_rss_mib']} |")
    lines += ["", f"Analytic preflight for this model: `{json.dumps(report['analytic_target']['recommended'])}`",
              f"Analytic 600B @ 100 tok/s: {report['analytic_infeasible_600b_100tps']['verdict']} - "
              + " ".join(report['analytic_infeasible_600b_100tps']['bottlenecks']), "",
              f"Gate: `{json.dumps(report['gate'])}`"]
    (a.out / "n9-measured-tune.md").write_text("\n".join(lines) + "\n")
    print(json.dumps(report["gate"]))


if __name__ == "__main__":
    main()
