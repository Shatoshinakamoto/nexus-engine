# Decode step clock (`BSL-8`)

Opt-in measurement from the [Basalt optimizations plan](../roadmap/BASALT-OPTIMIZATIONS-PLAN.md), in
`crates/nexus-runtime/src/step_clock.rs`. The idea follows Basalt's `window_clock.hpp` (MIT, Jesús Gulfo, commit
`2b9ba7f`); NEXUS times CPU stages instead of GPU window parts. No code was copied.

## Overview

A speed claim needs a cause. With `NEXUS_STEP_CLOCK=1`, every decode step is split into exclusive time parts:
**matvec** (weight matrix times vector), **attention** (over the KV cache), **head** (output norm and LM head),
**sample**, **draft** (speculative proposals) and **other** (norms, RoPE, residual adds, routing, bookkeeping).
The parts add up to the step's wall time. `GET /api/ps` shows them under `nexus_serving.step_clock`.

## How it works

- Each thread keeps a small fixed-size stack of open parts. Opening a part charges the elapsed time to the part
  around it, then starts its own clock; closing does the reverse. So time is never counted twice.
- `head` and `attention` **absorb** what they call: the LM head's matvec counts as head, not matvec.
- Parts are recorded only inside a decode step (`GenSession::step`). Prefill and the batching scheduler's split
  `begin_step` / `complete_step` path are not timed.
- Pool workers' time for a matvec is inside the caller's matvec part, so the split is the token's wall time, not CPU
  time. Drafting by early exit runs layers inside the draft part; their matvecs count as matvec.
- Totals are process-wide atomic counters. Output: `steps`, `ms_per_step`, and per part `ms_per_step` and `share`.

Example (cloud 4 vCPU, Qwen2.5-Coder-1.5B Q8_0, 4 LCB problems, 2026-12-13): matvec 80.5 %, head 12.9 %,
attention 3.2 %, other 3.2 %, sample 0.2 %, 113 ms per step.

## How it is secure

- **Security Standards:** Enforces input/resource bounds (CWE-20, CWE-400) and least-privilege loopback execution (NIST SP 800-53 SI-10, OWASP ASVS L2).


| Threat | Control | Reference |
|---|---|---|
| Leaking prompts through metrics | Counters hold numbers only: no tokens, prompts or paths | CWE-200, CWE-532 |
| Counter overflow | Saturating adds | CWE-190 |
| Unbounded nesting | Fixed stack of 16; deeper parts are not timed and use no memory | CWE-400 |
| Bad switch values | Allow-list `1`/`on`/`true`; anything else is off | CWE-20 |

`/api/ps` is an existing route with its existing access rules. No `unsafe` code.

## How to use it

```sh
NEXUS_STEP_CLOCK=1 nexus-runtime serve --models-dir ~/models --port 11500 &
# ... send requests ...
curl -s http://127.0.0.1:11500/api/ps | python3 -c "import json,sys; print(json.load(sys.stdin)['models'][0]['nexus_serving']['step_clock'])"
```

Totals run from server start; restart the server between A/B configs.

## Dependencies

Rust standard library and the `serde_json` already used by the runtime. No new crates. CVE check: not applicable,
2026-12-13.

## Limitations & known risks

- Two `Instant::now()` calls per part, about 200 parts per token on a 1.5B model: a few microseconds on steps of
  around 100 ms (well under 0.1 %). It is off by default anyway.
- Not per request: the totals mix every session served since start.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `step_clock` is `null` | Switch off | Start the server with `NEXUS_STEP_CLOCK=1` |
| `steps` stays 0 | Requests ran through the batching scheduler (`NEXUS_BATCHING=1`) or only prefill happened | Measure without batching |
