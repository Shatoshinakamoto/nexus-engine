# Notes for 2026-12-07_222348Z_swarm_049a478

## 2026-12-07 22:24 UTC

swm19.log attached = the full suite run just before this commit (nexus-swarm 76 + runtime swarm/lora unit tests + swarm_stage_lab with real Qwen3-0.6B inference splits): 151 passed, 0 failed. Its source differed from this commit only in the body of the opt-in real training test (then skipped). One-node LoraTrainer on Qwen3-0.6B gives a non-finite loss after step 1 (pre-existing trainer limit), so Qwen2.5-0.5B is the real reference.
