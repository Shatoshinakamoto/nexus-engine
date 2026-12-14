# NTI-9 study: tool pruning, a 3-confirmation micro-skill and a failure-loop redirect

Date: 2026-12-13. Row: NTI-9 in [the native tools plan](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Gate: at least 10% fewer tokens with no pass-rate loss. Ideas from TokenEconomizer (MIT, Microsoft), read from its
public description only; no code taken.
**Result: partial.** Pruning unused tools cut tokens by 45%. The pass side of the gate could not be measured,
because the 1.5B model solves almost none of these problems in any arm, and it never called a tool, so the
micro-skill and the redirect were never tried. The row stays open for a 7B re-run on the PC (NTI-PC-9).

## Method

- Harness: [`scripts/research/nti9_agent_study.py`](../../scripts/research/nti9_agent_study.py). It is a tool-using agent
  loop over LiveCodeBench problems (owner rule: LCB-style scoring) on any OpenAI-compatible endpoint. It uses native
  `tools` and the runtime's tool-call parser.
- Tools: `run_public_tests` and `submit` do real work. Ten more are typical coding-agent tools (files, grep, web,
  git, pip, ask the person) that answer "not available" here. All model code runs only in the LCB sandbox.
- Problems: the first 24 of the NTI-7 set (v6 easy, seed 1). Even positions form the **design** half and odd
  positions the **held-out** half. Everything learned on the design half is frozen and then applied to held-out.
- Arms, each adding one idea:
  1. **base**: all 12 tools.
  2. **prune**: tools never called in base/design are removed.
  3. **skill**: a fact is promoted only after 3 confirmations in the design half, namely "public tests passed and the
     same code was submitted". Once promoted, a full pass of the public tests submits automatically.
  4. **redirect**: two identical failed test runs in a row add a "try a different approach" message. This is a
     rule, not a judge model, so no hidden judge cost.
- Tokens = the runtime's `prompt_tokens + completion_tokens`, summed over every turn.

## Results (Qwen2.5-Coder-1.5B Q4_K_M, native runtime)

| Arm | Design solved | Design tokens | Held-out solved | Held-out tokens | vs base (held-out) |
|---|---|---|---|---|---|
| base (12 tools) | 1/12 | 15,683 | 0/12 | 15,592 | — |
| prune (2 tools) | 0/12 | 8,706 | 0/12 | 8,518 | −45.4% |
| skill | not promoted (0 confirmations): same configuration as prune | | | | |
| redirect | 0/12 | 8,706 | 0/12 | 8,518 | −45.4% (0 redirects) |

- The token cut is real and mechanical. Ten unused tool schemas cost about 590 prompt tokens on every turn.
- The model answered every problem with plain text and a code block, and never used a tool. With no tool calls,
  no micro-skill can be confirmed and no failure loop can occur.
- Floor effect: without any tools, the same model solves 2 of the design problems and 0 to 1 of the held-out
  ones (NTI-7 run). "0 vs 0 solved" therefore says nothing about pass loss. The one design problem lost under
  pruning (1 → 0) is within that noise.

## Decision

- Nothing is built yet. Under the owner's rule (build only what measures better), the gate's pass side is still open.
- NTI-PC-9: re-run the same script with Qwen2.5-Coder-7B (or larger) on the owner's PC. That model uses tools and
  solves enough problems to measure pass loss. In the cloud box, loading the 7B model next to the 1.5B ran out of
  memory.
- If the PC run passes, pruning is the first thing to build. It fits the MCP gateway's tool list per session and
  needs a per-project count of calls per tool, which nothing keeps today.

## Evidence

- [`2026-12-13_003750Z_agent-nti9_581dc49`](../../HistoryTest/runs/2026-12-13_003750Z_agent-nti9_581dc49/RUN.md)
  (all per-problem rows, learned items, summary, log).
