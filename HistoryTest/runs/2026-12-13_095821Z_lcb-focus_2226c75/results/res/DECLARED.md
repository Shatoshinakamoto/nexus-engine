# ACC-5 Focus declaration (written before any Focus sample was scored), 2026-12-13
- One setting only: NEXUS_SAMPLER_ENTROPY_CAP=1.0 nats, T=0.8, seed 100, --n 3, max 1000, same 80 problems
  (set80.jsonl) and model (Qwen2.5-Coder-1.5B Q4_K_M) as the plain T=0.8 samples s15/s15p.
- Metrics: pass@1 averaged over the 3 samples (240 paired runs), first-sample pass (80), best-of-4 adaptive
  (greedy g15 + 3 samples, public tests pick) vs 42.5 %; seconds and completion tokens.
- Kept if any accuracy metric gains with a 95 % paired interval above 0 and no metric loses beyond its interval.
