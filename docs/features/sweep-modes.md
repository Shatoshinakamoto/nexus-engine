# Sweep modes and configurable retrieval

*Added 2026-11-30 on the owner's request: "different running methods on the sliced dynamic runtime like sweep till
answered ... sweep this many cycles ... incremental sweeps ... more optimal and even more efficient sweep setup
designs", and "configurable retrieval modes within the desktop application for models, and for the nxm model and
for the runtime". Code: `crates/nexus-runtime/src/sweep_exec.rs`, `crates/nexus-runtime/src/retrieval_settings.rs`,
`rewrite_manifest` in `crates/nexus-ollama/src/nexus_format.rs`, desktop `claude-ui/src/views/RuntimeRetrieval.tsx`.
Task list: [`roadmap/SWEEP-MODES-ROADMAP.md`](../roadmap/SWEEP-MODES-ROADMAP.md). Research basis:
[`research/selective-retrieval-plan.md`](../research/selective-retrieval-plan.md). Commands:
[`sweep`](../commands/sweep.md), [`retrieval-defaults`](../commands/retrieval-defaults.md),
[`retrieval-settings`](../commands/retrieval-settings.md). Settings file:
[`configuration/retrieval-settings.md`](../configuration/retrieval-settings.md).*

## 1. Overview

A **sweep** answers a question over a body of text that is too big, or too slow, to put in one prompt: a long
document, a codebase dump, a dataset export. The text is cut into **slices**; each **cycle** shows the model the
question and a window of slices, and the runtime decides from the reply whether to stop.

What existed before this feature (checked 2026-11-30):

| Existing piece | What it really does |
|---|---|
| Fourth Mode `CyclePolicy::{IncrementalTurns, ExhaustiveSweep}`, `POST /v1/nexus/sweeps/start` and `/step` | Moves a cursor over slice *numbers* derived from a parameter count. Opens no file and runs no model. Until this change the exhaustive sweep also wrote made-up "Verified invariant" findings (MA-36, now fixed: it records none). |
| Slice governor `SliceExecutionPolicy` (7 policies incl. "Full Audit Sweep" and "Incremental Round-Robin"), desktop Runtime → Governor | Chooses which slice numbers a policy *would* mount under a given load. Its "What if?" card says it does not run a model. |
| `nexus-ollama slice-run` (big-model slicing) | Really loads and verifies weight slices of 600B-class models under a RAM budget; no forward pass. |
| Chat (`/v1/chat/completions`) | One forward pass over the whole prompt: the "full audit", one-shot way every model runs today. |

So the "incremental" and "full audit" choices in the desktop were planning views. This feature adds sweeps that
actually run a native model, with these modes:

| Mode | Owner's words | Stops early? | Use it when |
|---|---|---|---|
| `full` | full audit sweep | an answer does not stop it: it reads slice after slice, then picks the majority grounded answer. **It ends after 256 cycles**, also when slices are left (see "Limits of one sweep") | you need every slice read (audits, "find all") |
| `cycles` (N) | sweep this many cycles | no; exactly N cycles | a fixed time/compute budget |
| `until_answered` | sweep till answered | yes, at the first accepted answer; at most `max_cycles` | single-answer questions (the efficient default) |
| `incremental` | incremental sweeps | yes; one cycle per call, resumed from a saved state | turn-by-turn chat, pausing, spreading work over time |

and these efficiency options, each usable with every mode:

| Option | Values | Effect |
|---|---|---|
| `order` | `ranked` (default), `sequential`, `stratified` | `ranked` visits slices by BM25 score against the question, so `until_answered` usually stops in cycle 1; `stratified` makes every cycle span the whole document |
| `schedule` | `fixed` (default), `doubling` | `doubling` shows 1, 2, 4 … slices (up to `slices_per_cycle`): cheap first look, wider later |
| `confirm` | off (default) / on | before accepting, re-ask with only the quoted slice and require the same answer |
| `carry_notes` | on (default) / off | carry `NOTE:` lines between cycles so facts from different cycles can be combined |
| `carry_state` | off (default) / on | `SWP-R5`: instead of notes, each cycle sees the slices of the cycles before it. The model's state after them is kept, so only new slices are read; works for attention, Mamba and hybrid models. When the window no longer fits it starts again at the current slices |

Retrieval options are **configurable at three levels** (owner 2026-11-30), merged field by field:

1. the request (`/v1/nexus/sweep/run` `options`, CLI flags, the desktop "Try a sweep" options) — highest;
2. the runtime settings (`retrieval-settings.json`, `POST /v1/nexus/retrieval/settings`, desktop Runtime → Retrieval);
3. the model's own defaults — a `retrieval` block in the `.nexus` manifest, which a compiled `.nxm` carries in its
   embedded manifest (`nexus-runtime retrieval-defaults --set`);

then built-in defaults. The runtime can be told to ignore model defaults (`allow_model_defaults: false`).

## 2. How it works

```mermaid
flowchart TD
  Q[question + slices] --> V[validate sizes, ids; SHA-256 of question and slice set]
  V --> O[visit order: sequential / BM25 ranked / stratified]
  O --> W[take window: fixed or doubling; shrink until prompt fits the token budget]
  W --> P[prompt: rules + question + carried notes + numbered slices marked as data]
  P --> M[native NexusEngine generate_chat, greedy]
  M --> R[parse ANSWER / EVIDENCE / NOT FOUND / NOTE]
  R --> G{evidence found verbatim in a shown slice?}
  G -- no --> C[record cycle: ungrounded / not found / unparsed]
  G -- yes --> F{confirm on?}
  F -- yes --> K[re-ask with only that slice; same answer?]
  F -- no --> A[accepted answer]
  K -- yes --> A
  K -- no --> C
  A --> S{mode stops early?}
  S -- until_answered / incremental --> E[stop: answered]
  S -- full / cycles --> C
  C --> N{more slices and cycles left?}
  N -- yes, not incremental --> W
  N -- no, or incremental --> X[report + resumable state]
```

**Stopping rule.** An answer stops a sweep only if (1) the reply has `ANSWER:` and `EVIDENCE:` lines, (2) the
evidence, lower-cased with punctuation and spacing normalised, is at least 12 characters and appears verbatim in one
slice shown in that cycle (parts split by `...` must appear in order in the same slice), and (3) with `confirm`, the
second pass repeats the answer. Check (2) is done by the runtime against the slice text, never by the model, so a
quote the model invents cannot stop the sweep. An accepted answer is therefore **grounded**, not proven correct; the
report says which checks passed, and an ungrounded suggestion is returned separately as `unverified_candidate`.
Before check (2), the evidence value is reduced to its quoted span when it has one, or loses one short trailing
citation such as `(s03)` or `[excerpt 2]`; models often add these, and the first real run was rejected for it. This
only removes text, so check (2) is as strict as before.

**Limits of one sweep.** A sweep takes at most 8 MiB of text in at most 4,096 slices, and it runs at most 256 cycles in
every mode. With the default window (4 slices of 1,500 characters) 256 cycles read at most about 1.5 million characters.
A longer text is not read to its end, also not with `full`. The report then holds `stopped_early`, one sentence with the
number of slices that were and were not read, next to `slices_visited`, `slices_total` and `coverage`. The desktop shows
it. Mode `cycles` says the same when the number of cycles you asked for left slices unread (since 2026-12-26).
`stopped_early` is also set when `until_answered` or `incremental` used up `max_cycles` (default 32) without an
answer. A finished sweep cannot be continued past 256 cycles. To read more text in one sweep, use larger slices
(`slice_chars`) or more slices per cycle (`slices_per_cycle`, up to 64), as far as the model's context allows, or send the
text in parts.

When a request gives `text` without `slice_chars`, the runtime uses 1,500 characters, or more when the text would
otherwise make over 4,096 slices (about 3,100 characters for 8 MiB).

**Incremental state.** Every report carries a `state` object: visiting order, next position, cycles done, carried
notes, status, accepted answer, and the SHA-256 of the question and of the slice set. Sending it back continues the
sweep; a state for a different question or different slices, a tampered order, or out-of-range numbers is refused.

**Token budget.** The prompt for a cycle must fit `min(model context, max_prompt_tokens) - max_new_tokens`; the
window shrinks one slice at a time until it fits, and a single slice that cannot fit is an error naming the slice.

**Key components**

| Piece | Role |
|---|---|
| `sweep_exec::run_sweep` | the controller (modes, order, schedule, stop rule, notes, confirm, state) |
| `sweep_exec::EngineCycleModel` | the native engine behind the `CycleModel` trait (chat template, greedy decoding) |
| `sweep_exec::bm25_scores`, `chunk_text` | ranking and slicing |
| `retrieval_settings::resolve` | request > runtime > model > built-in merge, with the source of each field |
| `nexus_format::rewrite_manifest` | writes a model copy with a new `retrieval` block; payload copied and re-verified |
| `POST /v1/nexus/sweep/run`, `GET/POST /v1/nexus/retrieval/settings`, `POST /v1/nexus/retrieval/resolve` | server routes |
| Runtime → Retrieval (desktop) | settings card and "Try a sweep" card (cycles table, evidence, option sources) |

## 3. How it is secure

Threat model: question, slices and saved states come from a client or a file; model defaults come from a downloaded
model file; model replies are untrusted output; slices can carry prompt-injection text.

| Control | Standard |
|---|---|
| Every size and count bounded: 4,096 slices, 32 KiB per slice, 8 MiB of text in total (the request body may be up to 26 MiB, because JSON writes line breaks, quotes and some letters longer), 256 cycles, 64 slices per cycle, 1,024 reply tokens, notes 2 KiB, raw reply 2,000 characters, settings file 64 KiB, model block 16 KiB | CWE-400, CWE-770, NIST SC-6 |
| Strict parsing (`deny_unknown_fields`) and allow-list enums at all three levels; the merged options are validated once more, so no level can ask for more work than a direct request | CWE-20, NIST SI-10, ASVS V5.1 |
| Saved states bound to SHA-256 of the question and of the length-prefixed slice set; order must be a permutation | CWE-345, NIST SI-7 |
| The stop decision is checked against slice text, not taken from the model; slices are marked as data in the system prompt | OWASP LLM01 (prompt injection), CWE-345 |
| Question, slices, answer, candidate and every raw reply pass the runtime content gate (prompt and output stages) | W5-F6, D10 |
| Control characters removed from stored replies and notes; ids with control characters refused | CWE-117 |
| Folder sources only under roots listed in `NEXUS_SWEEP_ROOTS` (deny by default); `..` and absolute parts refused; links never followed; canonical prefix re-checked before every read; per-file 512 KiB, 2,000 files, 50,000 entries, depth 24 | CWE-22, CWE-59, CWE-400, NIST AC-3 |
| Extras validated with allow-listed ranges (votes 2..=7, shards 2..=8, groups 2..=32, floor 0..=1); custom orders pass the same permutation check as a client state; voting and the confidence floor can only remove answers; a floor with no confidence figure rejects (fail closed); HyDE passages and group summaries rank only and never ground an answer | CWE-20, CWE-345, CWE-636 |
| `/sweep/stream` gates every cycle's model text before sending it; a refusal sends `error` and stops the run; bounded channels | W5-F6, CWE-400 |
| `POST /v1/nexus/retrieval/model-defaults` is a management route and a desktop SENSITIVE action; it writes a new file only (refuses an existing name or a link at the target) through `rewrite_manifest` | CWE-306, CWE-73, CWE-59, NIST SI-7, AU-2 |
| `POST /v1/nexus/retrieval/settings` is a management route (token + local origin) and a desktop SENSITIVE action (native confirmation + audit); changes are recorded as security events | CWE-306, NIST AC-3, AU-2 |
| Settings file: links refused, atomic `create_new` + rename; a broken file blocks sweeps instead of silently using defaults (fail closed) | CWE-59, CWE-367, CWE-636 |
| `rewrite_manifest`: may not change tensors, layers, architecture or the payload digest; payload re-hashed while copying; new header digest; output must be new | CWE-345, CWE-73, FIPS 180-4 |
| The planning cycler no longer fabricates findings (MA-36) | CWE-345, NIST SA-11 |
| No new dependencies | NIST SSDF PW.4 |

## 4. How to use it

**CLI** (prints a JSON report):

```bash
# Sweep till answered over a text file (ranked order, defaults for the rest)
nexus-runtime sweep --model models/phi4mini.nexus --question "What is the archive password?" --file notes.txt

# Sweep exactly 2 cycles of 3 slices, in order
nexus-runtime sweep --model m.nexus --question "..." --file notes.txt --mode cycles --cycles 2 --order sequential --slices-per-cycle 3

# Incremental: one cycle per call, continue from the saved state
nexus-runtime sweep --model m.nexus --question "..." --file notes.txt --mode incremental --state-out s1.json
nexus-runtime sweep --model m.nexus --question "..." --file notes.txt --mode incremental --state s1.json --state-out s2.json
```

**Runtime settings** (machine-wide): `nexus-runtime retrieval-settings --set my-settings.json`, or desktop
Runtime → Retrieval → Save (asks you to confirm), or `POST /v1/nexus/retrieval/settings` with the management token.

**Model defaults**: write a profile and store it in a copy of the model:

```bash
echo '{"mode":"until_answered","order":"ranked","slices_per_cycle":3,"confirm":true}' > profile.json
nexus-runtime retrieval-defaults --model phi4mini.nexus --set profile.json --out phi4mini-sweep.nexus
nexus-runtime retrieval-defaults --model phi4mini-sweep.nexus      # show
```

**HTTP**:

```bash
curl -s localhost:11436/v1/nexus/sweep/run -H 'content-type: application/json' -d '{
  "model": "phi4mini", "question": "What is the archive password?",
  "text": "....long text....", "slice_chars": 1500,
  "options": {"mode": "until_answered", "order": "ranked"}
}'
# Continue an incremental sweep: send the same question and text with "state": <report.state>.
curl -s localhost:11436/v1/nexus/retrieval/resolve -H 'content-type: application/json' -d '{"model":"phi4mini"}'
```

**Desktop**: Runtime → Retrieval. The left card holds the machine-wide settings; the right card runs a sweep over
pasted text, shows each cycle, the answer with the quote that was found, and which level set each option. For an
incremental sweep, press **Next cycle**.

## 5. Dependencies

No new crates or npm packages. Uses `sha2 0.10`, `hex 0.4`, `serde 1`, `serde_json 1` and `clap 4.5` (Rust) and
React (desktop), all already pinned in the workspace lockfiles and covered by the existing `cargo audit` /
`npm audit` runs listed in [`SECURITY-LOG.md`](../SECURITY-LOG.md). The `claude-ui` `npm ci` on 2026-11-30 reported
0 vulnerabilities.

## 6. Limitations and known risks

- **Data slices only.** These modes change which *text* the model reads, not which *weights* run. Weight-slice
  sweeps (early exit, MoE expert prefetch) are planned in the research plan (`SWP-W1`..`W5`) and need the native
  runtime work; skipping layers of a model that was not trained for it changes its answers.
- **Grounded is not correct.** A real quote can be misread; use `confirm` for important answers. Multi-hop
  questions whose facts sit in different slices rely on carried notes and may not stop early.
- **Small models follow the reply format poorly.** In the cloud run, Qwen2.5-0.5B answered `NOT FOUND` even when
  shown the right slice, and Granite 4 H 1B wrote `EVIDENCE` without `ANSWER`; both then never stop early (the safe
  failure). Phi-4-mini followed the format. Use a 3B+ instruct model.
- **Speed.** Every cycle re-reads the rules and question. Set `NEXUS_PREFIX_CACHE=4` to reuse that prefix on
  attention models; SSM/hybrid models cannot share KV pages. On the 4-core cloud container a 3.8B Q4 model reads
  about 1-2 prompt tokens per second, so benchmarks belong on a faster machine.
- **Streaming is on its own route.** `POST /v1/nexus/sweep/run` answers when the whole call has finished;
  `POST /v1/nexus/sweep/stream` sends one event per finished cycle ([section 9](#9-2026-12-07-additions-extras-sources-streaming-model-defaults-chat)).
  The desktop and the `nexus-runtime sweep` command do not show cycles live. A sweep in parallel shards streams only its `done` event.
- **`.nxm` v2.1 composites** do not carry retrieval defaults yet (only the `.nexus` manifest and `.nxm` files with an
  embedded `.nexus`); `SWP-C3`.
- **Prompt injection.** Slices are marked as data and the stop rule checks quotes, but a slice can still steer the
  wording of an answer; the content gate and the evidence display are the mitigations.

- **The desktop** sends a document of up to 8 MiB, measured as the request writes it (a line break or a quote counts
  twice), and waits two minutes for the answer. A sweep that takes longer ends with a time-out message in the window;
  the runtime still finishes it, but its answer is lost. For long sweeps use `nexus-runtime sweep`.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| `413` "the request body is ... over the route's ... cap" | The request is larger than 26 MiB. Send at most 8 MiB of text |
| `text is too large: one sweep takes at most 8 MiB` | Split the text into parts |
| `text makes more than 4096 slices; raise the slice size` | The given `slice_chars` is too small for this text; leave it out or raise it |
| `stopped_early` in the report | The sweep used up its cycles; see "Limits of one sweep" in section 2 |
| `mode `cycles` needs `cycles`` | Give a cycle count (`--cycles N` / `"cycles": N`) |
| `slice '...' needs N prompt tokens ... above the ...-token cycle budget` | Use smaller slices (`--slice-chars`), fewer reply tokens, or a larger `max_prompt_tokens` |
| `sweep state belongs to a different question` / `slice set` | Send the same question and text as the call that produced the state |
| `retrieval settings are blocked: ...` | The settings file is broken; fix it or save valid settings (`retrieval-settings --reset`) |
| `model retrieval defaults are not valid` (in `model_defaults_note`) | The model's block was skipped; rewrite it with `retrieval-defaults --set` |
| Status `exhausted` with an `unverified_candidate` | The model answered but its quote was not in the slices; try `order: ranked`, a larger model, or read the cited slice yourself |
| `a manifest rewrite may not change tensors ...` | Only the `retrieval` block can be changed with `retrieval-defaults` |

## 8. Benchmark plan and results

Plan (owner: "test runs and benchmarks of ... the incremental sweep use case and testing prompts with it"):
`tests/real/runtime/sweep_bench.py` runs seven configurations on a seeded 12-slice corpus with facts planted at known
slices: the one-shot full audit (every slice in one prompt, how models run today), full sweep in cycles of 3,
2 cycles, until-answered sequential, until-answered ranked, until-answered ranked with doubling, and incremental
(one call per cycle, resumed from the saved state). It records accuracy, wrong stops, cycles, prompt tokens and model
time. Each run is archived under `HistoryTest/`; the PC run uses the owner's machine (A: drive) for the second
verification. Results are in the security log entry and the run folders linked from
[`CHANGELOG.md`](../CHANGELOG.md) for 2026-11-30.

### Results: owner's PC, Llama 3.1 8B q4_0, 4 questions × 7 configurations (2026-11-30)

Run [`HistoryTest/runs/2026-11-30_092102Z_runtime_9cc115a`](../../HistoryTest/runs/2026-11-30_092102Z_runtime_9cc115a/RUN.md),
commit `9cc115a`, release build, CPU backend (Ryzen 9 5900X).

| config | correct | stopped wrong | mean cycles | mean prompt tokens | mean model s |
|---|---|---|---|---|---|
| oneshot_full (today's one-shot full audit) | 4/4 | 0 | 1.0 | 634 | 129 |
| full_k3 | 4/4 | 0 | 4.0 | 1333 | 208 |
| cycles2_k3 | 2/4 | 0 | 2.0 | 583 | 104 |
| until_seq_k3 | 4/4 | 0 | 2.5 | 777 | 130 |
| until_ranked_k3 | 4/4 | 0 | 1.0 | 295 | 66 |
| until_ranked_doubling | 4/4 | 0 | 1.0 | 205 | 52 |
| incremental_ranked_k3 | 4/4 | 0 | 1.0 | 295 | 64 |

What it shows:
- **No wrong stops.** No configuration stopped on a wrong answer and no reply was rejected as ungrounded, so the
  grounded stop rule cost no accuracy on this corpus (EXP-SWP-01).
- **Ranked "till answered" and incremental beat the one-shot audit on cost at equal accuracy:** every answer was found
  in the first cycle with 32–47% of the one-shot prompt tokens and about half the model time; doubling was cheapest
  (205 tokens, 52 s). This supports EXP-SWP-02 for single-fact questions.
- **Order matters for early stopping.** Sequential "till answered" costs more than the one-shot run when the fact is
  late (Q3 needed all 4 cycles); "N cycles" with sequential order misses facts beyond its cap (the two `cycles2_k3`
  misses are `cycle_limit`, not wrong answers).
- **Caveats:** a small synthetic corpus (12 slices) whose facts share words with the questions, which favours BM25.
  Paraphrased and two-hop questions (EXP-SWP-03/04, SWP-B4) are the next test. Timings are one run each.

### Results: cloud, Phi-4-mini Q4, 1 question × 4 configurations (2026-11-30)

Run [`HistoryTest/runs/2026-11-30_093455Z_runtime_9cc115a`](../../HistoryTest/runs/2026-11-30_093455Z_runtime_9cc115a/RUN.md),
same commit, 4-core cloud CPU (slow, so reduced after a container restart stopped the longer run).

| config | correct | prompt tokens | model s |
|---|---|---|---|
| oneshot_full | 1/1 | 649 | 613 |
| until_ranked_doubling | 1/1 | 197 | 152 |
| until_ranked_k3 | 1/1 | 286 | 215 |
| incremental_ranked_k3 | 1/1 | 286 | 222 |

Every answer was grounded in the first cycle. It agrees with the PC run: the same accuracy for 30–44% of the
one-shot prompt tokens and a quarter to a third of the model time.

The first cloud row (Phi-4-mini) found a parser bug: a correct, exactly quoted sentence followed by `(s03)` was
rejected. It was fixed before this run (PR #339); see §2, stopping rule.

### Results: cloud, real documents through the desktop's HTTP route, Qwen2.5 0.5B (2026-12-07)

`tests/real/runtime/sweep_bench_http.py` drives `POST /v1/nexus/sweep/run`, the route the desktop's Runtime ›
Retrieval "Try a sweep" card calls, instead of the CLI. Its corpus is real text
(`tests/real/runtime/fixtures/sweep_real_corpus.json`: three project docs, 27,793 characters, cut by the runtime
into 21 slices of 1,500 characters) with seven questions: four answered in a sentence that shares the question's
words, three paraphrased or a lookup. Answers are matched whole-word, so "8" does not match "128". Incremental is
driven call by call with the returned state, as the desktop's "Next cycle" button does.

Run [`2026-12-07_041700Z_runtime-sweep-http_80f9480`](../../HistoryTest/runs/2026-12-07_041700Z_runtime-sweep-http_80f9480/RUN.md) (4-core cloud CPU, direct-load GGUF):

| config | correct | answered (wrong stops) | mean cycles | mean prompt tokens | mean wall s |
|---|---|---|---|---|---|
| oneshot_full | 1/7 | 2 (1) | 1.0 | 8,967 | 250 |
| full_k4 | 0/7 | 2 (2) | 6.0 | 9,820 | 104 |
| cycles2_k4 | 0/7 | 0 (0) | 2.0 | 3,555 | 39 |
| until_seq_k4 | 0/7 | 2 (2) | 5.1 | 8,476 | 91 |
| until_ranked_k4 | 0/7 | 1 (1) | 6.0 | 9,802 | 112 |
| until_ranked_doubling | 0/7 | 1 (1) | 9.6 | 9,268 | 88 |
| incremental_ranked_k4 | 0/7 | 1 (1) | 6.0 | 9,802 | 105 |

A 0.5B model is too weak for real documents: it answers `NOT FOUND` even when the ranked window holds the fact, and
its few accepted answers quote a real sentence that does not answer the question (wrong stops). So these rows do
not judge EXP-SWP-01/02; that moves to Gemma 4 E2B (cloud, reduced set) and Gemma 4 26B-A4B (owner's PC). One result
holds anyway: incremental over HTTP, with the state sent back on every call, used exactly the prompt tokens of
till-answered in one call (9,802 each).

### Results: cloud, real documents through the desktop's HTTP route, Gemma 4 E2B (2026-12-07)

Run [`2026-12-07_070218Z_runtime-sweep-http_e158430`](../../HistoryTest/runs/2026-12-07_070218Z_runtime-sweep-http_e158430/RUN.md), same corpus and questions, after both Gemma 4 fixes below:

| config | correct | wrong stops | mean cycles | mean prompt tokens | mean wall s |
|---|---|---|---|---|---|
| until_ranked_k4 | 6/7 | 1 | 1.0 | 1,898 | 333 |
| until_ranked_doubling | 7/7 | 0 | 1.1 | 783 | 133 |

Ranked till-answered found the answer in the first cycle for 13 of 14 runs, reading about 9% (doubling) to 21%
(four slices) of the corpus's roughly 9,000 tokens. The one wrong stop ("The policy file wins over all others") quotes a
real sentence about the policy file; the precedence sentence two lines later says command-line flags win. Doubling
read only two slices first, got `NOT FOUND` and found the right sentence in its second cycle. One wrong stop in 7 is
above EXP-SWP-02's 5% target, on a small set; the larger set with the one-shot and full sweeps for comparison is in
the later PC pass (Gemma 4 26B), because E2B prefills token by token here (about 5 minutes per four-slice cycle).

### Results: owner's PC, real documents through the desktop's route, Gemma 4 E2B and 26B-A4B (2026-12-07)

Run [`2026-12-07_114551Z_runtime-pc-pass_ec2e41a`](../../HistoryTest/runs/2026-12-07_114551Z_runtime-pc-pass_ec2e41a/RUN.md), all seven configurations on E2B (7 questions each):

| config | correct | mean cycles | mean prompt tokens | mean wall s |
|---|---|---|---|---|
| oneshot_full | 7/7 | 1.0 | 9,521 | 259 |
| full_k4 | 7/7 | 6.0 | 10,753 | 254 |
| cycles2_k4 | 5/7 | 2.0 | 3,766 | 79 |
| until_seq_k4 | 7/7 | 2.3 | 4,354 | 91 |
| until_ranked_k4 | 6/7 | 1.0 | 1,898 | 45 |
| until_ranked_doubling | 7/7 | 1.1 | 783 | 18 |
| incremental_ranked_k4 | 6/7 | 1.0 | 1,898 | 46 |

EXP-SWP-01 is met on real documents: ranked doubling matches the full sweep's 7/7 with 7.3% of its prompt tokens and
a fourteenth of the one-shot's time. EXP-SWP-02: ranked with four slices stopped once on a wrong but grounded answer
(the same question as in the cloud), doubling never. Incremental over HTTP used exactly the tokens of till-answered.
`cycles2_k4` missed the two answers that sit past slice 8, as expected for a fixed budget. Gemma 4 26B-A4B (two
configurations, three questions) answered 6/6 in one cycle each. The desktop click-through on the same PC passed its
direct-load chat and "Try a sweep" checks.

Gemma 4 E2B found two bugs first. The second: the runtime opened its replies with an empty thought channel that the
model's own template does not write, so it reasoned out loud and ran out of reply tokens (fixed in e158430, see
[native Gemma 4](native-gemma4.md)). The first: it writes its reasoning as plain text, closes it with `<channel|>` and writes
`ANSWER:` on the same line, so every cycle was `unparsed` (one question, 6 cycles, 28 minutes, no answer). The parser
now reads only the text after the last `<channel|>` or `</think>`; evidence is still checked word for word in a shown
slice. Unit test `parser_reads_the_reply_after_a_reasoning_marker`, run [`2026-12-07_041634Z_runtime-sweep-parse_80f9480`](../../HistoryTest/runs/2026-12-07_041634Z_runtime-sweep-parse_80f9480/RUN.md).

### 2026-12-07 cloud run: paraphrased and two-hop questions, extras (SWP-B4)

Qwen2.5-1.5B-Instruct q4_0 on the shared cloud CPU, 12 slices, 3 per cycle. Run [`2026-12-07_220325Z_runtime-sweep-bench_772f8d4`](../../HistoryTest/runs/2026-12-07_220325Z_runtime-sweep-bench_772f8d4/RUN.md).
"Found, not quoted" counts answers that named the right thing but gave no verbatim evidence, so the grounded rule
rejected them (correct behaviour for this rule).

| config | paraphrased correct (of 4) | found, not quoted | two-hop correct (of 2) | wrong stops | prompt tokens per question (para / two-hop) |
|---|---|---|---|---|---|
| until_ranked_k3 (baseline) | 0 | 3 | 1 | 0 | 1131 / 752 |
| auto_ranked | 1 | 2 | 1 | 1 | 1031 / 342 |
| hyde_k3 | 0 | 3 | 1 | 0 | 1131 / 752 |
| two_level_k3 | 0 | 3 | 1 | 1 | 1131 / 458 |
| votes3_k3 | 0 | 3 | 1 | 0 | 3393 / 2256 |
| floor06_k3 | 0 | 3 | 1 | 0 | 1131 / 752 |
| map_merge2_k3 | 0 | 0 | 1 | 1 | 1131 / 772 |

What it shows: ranking put the right slice in front for most paraphrased questions; a 1.5B model then fails the
quote. Every wrong stop is the same two-hop question ("Which event is the birthplace of the lighthouse keeper famous
for?"), answered "Mara Lind" with the bridge sentence as evidence: verbatim, but not an answer. The configs that stop
sooner (auto, two-level, map-merge) hit it; the baseline read on and did not. No extra improved on the baseline here,
so none becomes a default (owner rule 2026-12-06). Follow-ups: SWP-R10 (answer-relevance check, built
2026-12-10 and measured on the 2-question bench) and PC check P-SWP-1 with a larger model and the
`gate1_k3` config added to the list (the gate changes no outcome on the 1.5B cloud bench; a larger model
decides whether it should default on).

### Results: carried state against notes (EXP-SWP-05, cloud, 2026-12-26)

Qwen2.5-Coder-1.5B Q8_0, `tests/real/runtime/sweep_bench.py`, 4 planted and 2 two-hop questions, 3 slices per cycle
([run](../../HistoryTest/runs/2026-12-26_175528Z_runtime_920c0dd/RUN.md)):

| Order | Memory between cycles | Right | Wrong stops | Prompt tokens read |
|---|---|---|---|---|
| ranked | notes | 5 of 6 | 0 | 2,909 |
| ranked | carried state | 5 of 6 | 0 | 3,143 |
| in order | notes | 3 of 6 | 1 | 4,746 |
| in order | carried state | 3 of 6 | 3 | 2,897 |

Carried state helps when slices are read in order: 39% fewer tokens for the same number of right answers. It stopped on
a wrong answer more often, so it stays off by default; use it together with `confirm`. With ranked order most questions
end in the first cycle and there is nothing to save. The Mamba hybrid Granite 4.0 H 1B read 681 tokens instead of 1,155
for one question, but that small model did not keep the answer format in either mode.

## 9. 2026-12-07 additions: extras, sources, streaming, model defaults, chat

### 9.1 What was added

| Roadmap row | What | Where |
|---|---|---|
| SWP-14 | `POST /v1/nexus/sweep/stream`: Server-Sent Events, one `cycle` event per finished cycle (the `CycleRecord`), then `done` with the body `/sweep/run` returns, or `error`. Closing the stream stops the sweep after the current cycle; the last state can be resumed | `server.rs`, `sweep_exec::run_sweep_observed` |
| SWP-15 | `source: {"document": "<doc id>"}` sweeps an ingested document chunk by chunk (ids `name#chunk`); `source: {"dataset": {"domain": "<tag>"}}` sweeps `.nxdataset` ledger rows (id = row id; the known-wrong negative example is left out) | `sweep_sources.rs` |
| SWP-16 | `source: {"folder": {"path": "<root name>/<relative path>", "max_chars": 1500}}`: one slice per top-level definition (`fn`, `def`, `class`, `function`, Markdown heading, ...), ids `relative/path:line`; CLI `sweep --folder <dir>` | `sweep_sources.rs`, `main.rs` |
| SWP-17 | `extras.parallel: {"shards": 2..8, "models": [...]}`: map-merge. The BM25-ranked slices are dealt round-robin to the shards (each shard gets some of the best slices), each shard sweeps on its own engine in its own thread, the grounded answers are merged by majority (tie: best-ranked evidence slice) | `sweep_plus::map_merge` |
| SWP-18 | `extras.policy`: any Fourth Mode governor slice policy runs a real sweep. New seeded orders `random`, `hotspot` (BM25-weighted draw), `antithetic` (0, n-1, 1, n-2, ...) are also plain `order` values | `sweep_plus::policy_profile`, `sweep_exec::visit_order` |
| SWP-C3 | `.nxm` v2.1 composites: `defaults.composite.retrieval` is read through the verified composite reader and used before the embedded manifest's block; `model_defaults_from` says which | `sweep_plus::composite_retrieval_block` |
| SWP-C6 | `POST /v1/nexus/retrieval/model-defaults` `{model, retrieval \| null, out}` writes `<out>.nexus` with the block (source unchanged); desktop Model Workshop › Retrieval defaults (also on Runtime › Retrieval) | `server.rs`, `RuntimeRetrieval.tsx` |
| SWP-C7 | Chat › Answer from a document: paste or open a text file, ask; the runtime sweeps it (rule router on) and the chat gets the answer, the word-for-word quote and the slice id, or "No grounded answer" | `components/DocumentAnswer.tsx`, `lib/documentAnswer.ts` |
| SWP-C8, R9 | `extras.auto`: rule router (see the table below) | `sweep_plus::auto_profile` |
| SWP-R2 | `extras.expand: "hyde"`: the model drafts a short passage that would answer; BM25 ranks slices against question + passage | `sweep_plus::hyde_order` |
| SWP-R3 | `extras.embedding_model: "<model>"`: cosine rank from native embeddings fused with BM25 by reciprocal rank (k = 60) | `sweep_plus::dense_rrf_order` |
| SWP-R4 | `extras.two_level: {"group": 2..32}`: consecutive groups are summarised (cache by SHA-256 of the group text), groups ranked first, then slices inside each group | `sweep_plus::two_level_order` |
| SWP-R7 | `extras.votes: {"k": 2..7, "temperature": 0.1..1.5}`: k seeded samples per cycle; only a strict majority answer passes, else `NOT FOUND` | `sweep_plus::ExtrasModel` |
| SWP-R8 | `extras.min_confidence: 0..1`: an answer whose mean top-1 probability (`GenerationResult.confidence`) is below the floor is withheld | `sweep_plus::ExtrasModel` |

Rule router (`extras.auto`, first match wins; the request's own options always win over it):

| Condition | Options |
|---|---|
| at most 4 slices | `full` |
| aggregation cue ("how many", "list all", "every ", "count ", "summarize", "compare", ...) | `full`, sequential |
| multi-hop cue (" both ", " before ", " after ", " whose ", " who ", ...) | `until_answered`, ranked, doubling, notes, confirm |
| anything else | `until_answered`, ranked, doubling (the measured best on the PC, §8) |

### 9.2 Why the stop rule stays sound

Orderers (HyDE, dense, two-level, governor policies) only change which slices come first. Voting and the confidence
floor only remove answers. A drafted passage or a group summary is never a slice, so a quote from it never matches.
The executor still accepts an answer only when its evidence is copied word for word from a slice shown in that cycle.

**SWP-R10 answer-relevance check (opt-in, 2026-12-10).** The verbatim quote proves the text is in the slice, not that
the slice supports the answer: a two-hop question can stop on the bridge slice that names the wrong entity. When an
`evidence_check` cross-encoder model is configured, the executor scores the bare hypothesis
`This answers the question: <answer>` against the cited slice (and the slice paired with every other slice in the
window) and accepts only when the bare contradiction stays under the cap (0.30) **and** one of: the slice alone
entails the answer (bare entailment ≥ 0.35), a paired slice does, or the answer is a 1-4 word substring of the
slice. A rejection marks the cycle `Ungrounded` (the sweep keeps looking) and is recorded in the cycle's
`evidence` snapshot; a gate rejection cannot be overridden by a repeated answer. The contradiction is read from
the **bare** hypothesis on purpose: the question-prefixed form `<question> Answer: <answer>` scores 0.7259
contradiction for the correct gold kite answer on MiniLM, which would reject a right answer. Measured on the
2-question two-hop bench (`HistoryTest/runs/2026-12-10_232218Z_runtime_83ce968`): the bridge "Mara Lind" rejects
(0.2106 / 0.3373), the gold kite accepts (0.6517 / 0.1768 on the 2-sentence form, 0.5022 / 0.0655 on the
4-sentence bench text), the gold cat accepts via the substring path (0.1265 / 0.0238 on the 4-sentence text),
and the clerk/filler slices reject. On this 2-question bench the gate changed **no outcome** — the model's
cycle-0 kite answer is a verbose restatement that triggers the confirm pass with or without the gate, and the
cat answers both ways; the gate is defense-in-depth and its rejection evidence is recorded. Default off until
a larger-model PC check (P-SWP-1) shows a gain.

### 9.3 Use

```bash
# Codebase folder, rule router (CLI; the folder is yours, links are not followed)
echo '{"auto": true}' > /tmp/extras.json
nexus-runtime sweep --model qwen.nexus --question "Where is the retry limit set?" --folder ./src --extras /tmp/extras.json

# Server: approve a root first (deny by default), then sweep a folder under it
export NEXUS_SWEEP_ROOTS=/home/me/projects          # OS path-list; each root's last name is its handle
curl -s localhost:11436/v1/nexus/sweep/run -H 'content-type: application/json' -d '{
  "model": "qwen", "question": "Where is the retry limit set?",
  "source": {"folder": {"path": "projects/app/src"}}, "extras": {"auto": true}}'

# Stream cycles as they finish
curl -sN localhost:11436/v1/nexus/sweep/stream -H 'content-type: application/json' -d '{
  "model": "qwen", "question": "What colour is the door?", "text": "...", "options": {"mode": "full"}}'

# Two shards in parallel, HyDE ranking, 3 votes, confidence floor
curl -s localhost:11436/v1/nexus/sweep/run -H 'content-type: application/json' -d '{
  "model": "qwen", "question": "...", "text": "...",
  "extras": {"expand": "hyde", "votes": {"k": 3}, "min_confidence": 0.6, "parallel": {"shards": 2}}}'

# New model file with its own defaults (management token)
curl -s localhost:11436/v1/nexus/retrieval/model-defaults -H "authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" \
  -H 'content-type: application/json' -d '{"model": "qwen", "out": "qwen-sweep", "retrieval": {"mode": "until_answered", "schedule": "doubling"}}'
```

Response additions: `extras` (`order_source`, router `reasons`, HyDE `hypothesis`, preparation tokens, `vote_splits`,
`low_confidence`), `resolved.router`, `resolved.model_defaults_from`, `resolved.folder` (files read and skipped), and
`map_merge` instead of `report` for a parallel sweep. Only one orderer (expand, embedding_model, two_level) and one
of `policy` / `auto` per request.

`NEXUS_SWEEP_ROOTS` (environment, read per request): OS path-list of folders the server may sweep. Unset = folder
sweeps refused. Each root is canonicalised; a request names it by its last path component. Recommended: only project
folders, never a home directory or a drive root (an over-broad root exposes everything under it to anyone with access
to the runtime port).

### 9.4 Limitations

- The extras are **opt-in** and stay off by default until a real-model benchmark shows a gain (owner rule
  2026-12-06); the cloud B4 run is small (§8) and the decision run is PC check P-SWP-1 in the roadmap §F.
- HyDE and two-level spend extra model calls before the sweep (`prep_prompt_tokens` in the report); on a corpus that
  fits a few cycles they cost more than they save.
- Votes multiply the cycle cost by k. Map-merge on one CPU engine runs shards side by side on the same cores, so the
  wall time gain needs several engines or spare cores (`serial_ms` vs `total_ms` shows it).
- Map-merge shards cannot resume a saved state; P2P peers as shards are not wired.
- The folder splitter is a language-agnostic heuristic: a definition indented inside a block (nested function) stays
  in its parent's slice; very long units are cut at line ends.
- The desktop uses `/sweep/run`; it does not show cycles live (the bridge has no streaming call for runtime actions).

### 9.5 Troubleshooting

| Message | Fix |
|---|---|
| `folder sweeps are off: no folders are approved (set NEXUS_SWEEP_ROOTS)` | set the variable for the runtime process to the project folder(s) and restart it |
| `that folder is not under an approved root` | the first path part must be the last name of an approved root; no `..` |
| `choose at most one of expand, embedding_model and two_level` | pick one orderer |
| `embedding_model is not an embedding model` | name an embedding model (EmbeddingGemma, Qwen3-Embedding, ...) |
| `a model with the new name already exists` | choose another `out` name; nothing is overwritten |
| `two_level would make N groups (max 128)` | raise `group` or use fewer slices |

### 9.6 Test evidence

Unit tests `sweep_plus::tests` (12), `sweep_sources::tests` (6), `sweep_exec` (existing, all pass), route test
`crates/nexus-runtime/tests/sweep_routes_http.rs` (stream, document, dataset, folder, map-merge, policy, auto,
model defaults), desktop `claude-ui/tests/retrieval.test.ts` (18) and `claude-rust` core: run
[`2026-12-07_212114Z_runtime-sweep_772f8d4`](../../HistoryTest/runs/2026-12-07_212114Z_runtime-sweep_772f8d4/RUN.md). Real-model cloud run of SWP-B4 and the extras: §8, "2026-12-07 cloud run" table.


## NXDB store as a sweep source (NXDB-46, 2026-12-19)

`source: {"nxdb": {"store": "<name>"}}` on `/v1/nexus/sweep/run` and `/sweep/stream` sweeps a store registered in `nxdb.json`
(needs `enabled: true`). The `nxdb sweep-slices` helper (nexus-database repo) returns the store's documents ordered by the question
(topic probability x best rare word run: on a 120-partition test store the answering partition moved from mean rank 61.0 to 1.05), the
runtime cuts long documents into 1500-character slices and sweeps them like any other source. Same jail and gates as the NXDB chat hook
(`docs/features/nxdb-chat-context.md`). Real sweep benchmark on NXDB slices: PC-NXDB-46-1.
