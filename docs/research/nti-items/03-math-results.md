# Item 03: the 2026 math results, what is actually established, and how NEXUS uses them today

Owner ask: "fully grasp the mathematical advancement and how it can be utilized" and "properly ensure it can be
utilized here today". Read 2026-12-12 from primary sources (links at the end). This replaces the short table in plan
§3 where the two differ; the first pass was written before the expository papers and the full kernel reports below.

## 1. Three separate events (the file merges them)

| Date | Event | What is established | What is not |
|---|---|---|---|
| 2026-08-10 (rev. 08-13) | Anthropic research post: an unreleased Claude raised the proven lower bound on the share of Riemann zeta zeros on the critical line from **41.6% to 67.2%** | A real theorem, checked by Anthropic mathematicians (Alpöge, Furman), formalized in Lean with Eric Easley and passing the comparator tool; outside experts (Conrey, Goldston) read it. Process: ~650 failed ideas, then ~1.5 days, ~60 subagents, ~2,400 shell commands, ~31 M output tokens; the human mostly encouraged. | Not a proof of RH, and the post says the method is not expected to give one. |
| 2026-11-20 | Levent Alpöge releases a Lean proof, made "heavily" with Claude, of **RH** and **GRH for Dirichlet L-functions** | Five theorems in `Main.lean` (RH; RH written out; no Dirichlet L-zeros with Re s > 1/2; zeros in the strip on Re s = 1/2; the primitive-character GRH). Only Lean's three standard axioms. Checked by Lean's default and paranoid kernels, nanoda, con-leche, con-ron, lean4lean, comparator and `lake comparator`, and byte-identical rebuilds (Sutherland, MIT; Rubinstein, Waterloo; others). The Lean FRO and Mathlib Initiative stated "full confidence" (2026-11-21). A shorter proof (Luke Sernau, ~76,000 lines) followed on 2026-11-25. | **Size**: 175,187 files, ~17.4 M lines; export 61.6 GB unpacked; full check needs ~100 GB RAM, 48–72 h single-threaded kernels. **Human understanding**: expositions are in progress (Banks, arXiv:2612.09198, 39 pp.; Rubinstein's 57-page outline and 265-page guide); the zeta guide still reduces the key inequality to 13 hypotheses not proved in prose. Not peer reviewed; experts range from "likely correct" to "just a claim"; one published philosophical objection (Nielsen). "GRH" here means Dirichlet L-functions only, not Dedekind/Hecke/automorphic. |
| 2026-12-07 | Alpöge and an unnamed colleague announce abc over number fields, effective Roth, effective Mordell, Vojta and effective Zilber-Pink | 41 Lean files (~7,400 lines) of **statements**, each ending in `sorry`. | No proofs, no definitions (withheld), no paper. Nothing to check yet. |

Other claims in the file:

- **"Right definition" / unified theory**: Alpöge's framing for the December announcement; there is nothing public to
  evaluate until the definitions are released.
- **"Machine hermeneutics"**: Jack Clark's phrase (X post and Import AI 482, 2026-11-27) for the work of making sense of
  machine-made results. A real need (experts call the proof "unreadable for now"); the "TTHUE" metric in that story is
  fiction, not a measure anyone uses. `machinehermeneutics.info` (linked in the file) is a third-party interactive guide built by Aptifold that links to
  Clark's story; it is not run by Anthropic or Clark.
- **Cryptography risk** ("may expose banking and encryption"): **not supported**. RSA, elliptic curves and
  lattice schemes do not rely on RH being false; if anything, GRH being true is an assumption some algorithm analyses
  already make (for example, Miller's deterministic primality test is correct for all inputs under GRH). The genuine
  crypto issue is the quantum threat, which is unrelated and already handled by moving to NIST FIPS 203/204/205.
- **Compute demand**: true in one narrow sense shown here: checking a 61 GB proof took days on a 100 GB machine.

## 2. What this means for NEXUS (what is usable today)

Nothing in NEXUS depends on whether RH is true. What transfers is the **method**, which is exactly NEXUS's
direction (local agents, long runs, verified output):

1. **Trusted statement, untrusted proof.** The 47 MB `Challenge.lean` (what is claimed) is separate from the 61 GB
   proof (how), and checkers compare the two. NEXUS can apply the same split to model work: the person's test or spec
   is the frozen "challenge"; the model's code is the untrusted "proof". `nexus --check` already freezes the check's
   files; fast-anything's replay does the same for ports. → `NTI-52` generalises it: a hashed challenge file plus
   several independent checkers, all of which must pass.
2. **Several independent checkers.** The proof was accepted only after different kernels in different languages
   agreed. → `NTI-52` allows N checkers (e.g. tests + type checker + a second model as reviewer) and records each verdict.
3. **A real proof checker as a tool.** NEXUS already has the Cogentic proof-discovery harness
   (`crates/nexus-runtime/src/cogentic.rs`: rounds, prove/verify consensus, verified ledger with receipts), but its
   verifiers are external agents. → `NTI-51` (on top of the first pass's Lean checker tool, `NTI-23`): an opt-in **Lean checker verifier** (runs `lake build`, `#print axioms`
   and comparator in the `nexus` sandbox against a frozen challenge; receipt with hashes; Lean toolchain installed by
   the person, Apache-2.0, run as a separate program). It turns "the model says it proved it" into a kernel verdict.
4. **Long agent runs are now normal.** 60 subagents and 31 M tokens over 1.5 days is the shape the coordinator
   workflow, swarm and guardrail budgets are built for; this is evidence for keeping budgets, checkpoints and audit
   chains (ARX/guardrail) on by default for long runs.
5. **Machine hermeneutics as a product feature.** People need to understand machine output they cannot read whole.
   → `NTI-53`: the documenter (`DOC`) and code graph (`EMB-3`) produce a dependency outline of a large machine-made
   artifact, marking each part as checked, assumed or unexplained (the way Rubinstein's guide lists 13 open
   hypotheses), with links back to the checked pieces.
6. **Verification is heavy and parallel.** nanoda checked the proof in 28 minutes on 80 threads, versus 48 hours for one
   thread. A P2P network of volunteers could re-check large artifacts and sign receipts. This is an idea for the
   P2P-AI work, not a NEXUS engine row; it is passed on as a suggestion only.
7. **Crypto hygiene, not panic.** → `NTI-24` (extended; `NTI-54` was merged into it): inventory where NEXUS uses TLS and signatures, and confirm the hybrid
   post-quantum key exchange (X25519+ML-KEM-768) is offered wherever the TLS stack supports it; nothing to change
   because of RH.

LiveCodeBench-style scoring (owner 2026-12-12) is the same idea as point 1 for code: hidden tests are the challenge.

## 3. New plan rows

`NTI-51` Lean checker verifier for Cogentic (builds on `NTI-23`), `NTI-52` challenge + multiple checkers for agent
runs, `NTI-53` explain layer for large machine-made artifacts; `NTI-54` was merged into `NTI-24` (post-quantum check).

## 4. Sources (read 2026-12-12)

- Anthropic research, "Claude has improved on a longstanding lower bound ..." (2026-08-10): https://www.anthropic.com/research/riemann-zeta
- Lean FRO + Mathlib Initiative, "Lean verification of the Riemann Hypothesis" (2026-11-21): https://leanprover-community.github.io/blog/posts/riemann-hypothesis/
- A. Sutherland, verification report: https://math.mit.edu/~drew/grh/
- M. Rubinstein, checks and expositions hub: https://www.math.uwaterloo.ca/~mrubinst/alpoge_claude_grh/
- W. D. Banks, "The Alpöge-Claude proof of the Riemann hypothesis", arXiv:2612.09198 (2026-12-05): https://arxiv.org/abs/2612.09198
- Science Media Centre expert comments: https://www.sciencemediacentre.org/experts-comment-on-announcement-from-levant-alpoge-that-he-has-solved-the-riemann-hypothesis-with-the-help-of-claude/
- Fact check of the abc/Vojta announcement (2026-12-08): https://whatthefact.app/fact-checks/2026-12-08-anthropic-mathematician-claude-proved-abc-conjecture
- OfficeChai on Jack Clark and machine hermeneutics (2026-11-27): https://officechai.com/ai/machine-hermeneutics-jack-clark/
