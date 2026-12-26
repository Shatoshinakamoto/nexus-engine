# `site/assets/lab/specs/<id>.js`: the Visual Lab spec files

Supporting-file page. Feature: [features/site-visual-lab.md](../features/site-visual-lab.md). Checker:
[commands/site-check-labs.md](../commands/site-check-labs.md).

## What it is

One file per lab. It holds everything a lab says: its title, summary, status, the source files it follows, its
formula, its sliders and cases, a `model` function, and hand-worked examples. It is JavaScript, not JSON, because
the model is code.

| Question | Answer |
|---|---|
| Where it lives | `site/assets/lab/specs/<id>.js`. The file name is the lab id |
| What reads it | The site builder (`site/tools/build.mjs` through `labs.mjs` and `lab-pages.mjs`), the checker, and the reader's browser through the two generated scene files |
| What it may contain | Constants, arithmetic and text. No `import`, no page, network, clock or random-number access. The checker refuses those |
| Who approves a change | The repository owner, like any source change. A change to the model needs the cited source read again |

## Format

The file's default export is one object.

| Field | Type | Limits | Required | Meaning |
|---|---|---|---|---|
| `id` | string | lower-case letters, digits, dashes; 3 to 64 characters; equals the file name | yes | Lab id |
| `title` | string | 70 characters | yes | Plain title, no plan row numbers |
| `summary` | string | 320 characters | yes | What the feature does, in plain words |
| `status` | string | `on`, `opt-in`, `experimental`, `planned` | yes | Whether the feature is on by default, off by default, experimental, or not built yet |
| `statusNote` | string | 240 characters | yes | How it is switched on, or what is missing |
| `sources` | list | 1 to 6 entries | yes | Each entry is `{ path, symbols }`: a repository-relative file and 1 to 8 plain names (functions, types, constants) that the file contains |
| `formula` | string | 240 characters | yes | The rule the model follows, as text |
| `archetype` | string | `tiers` (4 nodes), `tree` (4), `mesh` (6), `matrix` (4), `journal` (5), `shield` (4), `wave` (4), `pipeline` (4) | yes | The shape the steps view draws |
| `nodes` | list of strings | exactly the node count of the archetype; 22 characters each | yes | Names of the drawn nodes |
| `controls` | list | 1 to 3 | yes | Sliders: `{ id, label (28), min, max, step, value, unit (12, optional) }`; write a unit in the plural (`slots`), the lab shows the singular for exactly 1. With `min < max`, `step > 0`, at most 4,000 positions |
| `modes` | list | 1 to 3 | yes | Cases the reader can pick: `{ id, label (28) }` |
| `model` | function `(p, mode)` | see below | yes | Works the result out from the clean slider values `p` and the case id `mode` |
| `checks` | list | at least 2 different ones | yes | Hand-worked examples: `{ params, mode, metric, states (optional) }` |

`model` returns `{ metric, steps }`:

- `metric`: `{ label (28), value (a finite number, 0 or more), unit (12), limit (optional number) }`. This is the
  lab's main number. The chart view plots it against the first slider.
- `steps`: 2 to 8 entries of `{ title (60), text (260), node, state, kv, meter, table }`. `node` is the index of
  the node the step lights up. `state` is `ok`, `warn` or `bad`. `kv` is up to 8 rows of
  `[label (28), value (44), class]` with class `hot`, `good`, `warn` or `bad` (optional). `meter` (optional) is
  `{ title, total, parts: [{ value, cls }], marks: [{ value }], left, right }`. `table` (optional) is
  `{ title, head, rows: [{ cells, cls }] }` with at most 8 rows and 4 columns of 44 characters.

A check passes when the model's main number is within one part in a thousand of `metric` and, when `states` is
given, each step has exactly that state.

Short example (the full one is `site/assets/lab/specs/prompt-reuse.js`):

```js
export default {
  id: 'example-lab',
  title: 'Reusing the start of a prompt',
  summary: 'What the feature does, in one or two plain sentences.',
  status: 'on',
  statusNote: 'On for the runtime server. NEXUS_PREFIX_CACHE=0 turns it off.',
  sources: [{ path: 'crates/nexus-runtime/src/engine.rs', symbols: ['KV_PAGE_TOKENS', 'lookup_aligned'] }],
  formula: 'reused = floor(shared ÷ 16) × 16',
  archetype: 'shield',
  nodes: ['Earlier prompt', 'Keep whole pages', 'Compare from start', 'Read the rest'],
  controls: [{ id: 'shared', label: 'Shared start', min: 0, max: 640, step: 1, value: 100, unit: 'tokens' }],
  modes: [{ id: 'server', label: 'Runtime server' }],
  model(p, mode) {
    const reused = Math.floor(p.shared / 16) * 16;
    return {
      metric: { label: 'Tokens reused', value: reused, unit: 'tokens' },
      steps: [
        { title: 'The earlier prompt is worked out', text: 'Why this step exists.', node: 0, state: 'ok', kv: [['Tokens', p.shared]] },
        { title: 'Whole pages are kept', text: 'A page holds 16 tokens.', node: 1, state: reused > 0 ? 'ok' : 'warn', kv: [['Pages', reused / 16]] },
      ],
    };
  },
  checks: [
    { params: { shared: 100 }, mode: 'server', metric: 96 },
    { params: { shared: 15 }, mode: 'server', metric: 0 },
  ],
};
```

## Every lab that has a spec

41 lab(s). Each was written for the owner's request of 2026-12-22 to go through every visual lab and
replace made-up numbers with models taken from the code (project thread "Update all project sites and visual
labs"). The cited files are why each lab exists: the lab explains that code.

| Lab id | Title | Status | Follows | Added |
|---|---|---|---|---|
| `audit-chain` | A log in which a change shows | on | `claude-rust/core/src/audit.rs`, `claude-rust/core/src/audit_log.rs`, `claude-rust/core/src/canonical.rs`, `claude-rust/core/src/limits.rs` | 2026-12-26 |
| `batching` | Answering several people at once | opt-in | `crates/nexus-runtime/src/batch.rs`, `crates/nexus-runtime/src/serving.rs`, `crates/nexus-runtime/src/engine.rs` | 2026-12-26 |
| `capability-router` | Which model gets the request | opt-in | `crates/nexus-runtime/src/capability_router.rs`, `crates/nexus-runtime/src/unx_routes.rs`, `crates/nexus-runtime/src/capability_graph.rs` | 2026-12-26 |
| `catdb-and-site-learning` | How the category database picks a topic for your question | opt-in | `crates/nexus-catdb/src/db.rs`, `crates/nexus-catdb/src/routing.rs`, `crates/nexus-runtime/src/catdb_routes.rs` | 2026-12-26 |
| `conversation-memory` | How much memory a conversation takes | on | `crates/nexus-runtime/src/engine.rs`, `crates/nexus-runtime/src/kv_store.rs` | 2026-12-26 |
| `cycle-modes` | The speed limit set by memory | experimental | `crates/nexus-runtime/src/bin/nexus-fit.rs`, `crates/nexus-runtime/src/fit_facts.rs`, `crates/nexus-runtime/src/fit_recommend.rs` | 2026-12-26 |
| `dbrt-architecture` | What a .dbrt file holds, and how much of it is read | experimental | `crates/nexus-ollama/src/dbrt_moe.rs`, `crates/nexus-ollama/src/dbrt.rs`, `crates/nexus-runtime/src/engine.rs`, `crates/nexus-ollama/src/main.rs`, `crates/nexus-catdb/src/dbrt_export.rs` | 2026-12-26 |
| `direct-loading` | Running a downloaded model file as it is | on | `crates/nexus-ollama/src/native_weights.rs`, `crates/nexus-ollama/src/paging_guard.rs`, `crates/nexus-ollama/src/direct.rs`, `crates/nexus-runtime/src/direct_load.rs`, `crates/nexus-ollama/src/quant.rs` | 2026-12-26 |
| `dynamic-slicing` | Cutting a big model into slices that fit the memory | opt-in | `crates/nexus-ollama/src/big_model.rs`, `crates/nexus-ollama/src/main.rs` | 2026-12-26 |
| `embodied-databases` | A step on loan: how two AI agents do not do the same work | opt-in | `crates/nexus-embodb/src/ledger.rs`, `crates/nexus-embodb/src/mcp.rs` | 2026-12-26 |
| `experience-memory` | How a remembered fix gains and loses trust | opt-in | `crates/nexus-catdb/src/lessons.rs`, `crates/nexus-proxy/src/failure_memory.rs`, `crates/nexus-catdb/src/mcp.rs` | 2026-12-26 |
| `file-formats` | Inside a .nxm model file | opt-in | `crates/nexus-ollama/src/universal.rs`, `crates/nexus-ollama/src/safetensors_nx.rs`, `crates/nexus-ollama/src/compiler.rs` | 2026-12-26 |
| `fit-check` | Will this model fit on this computer? | on | `crates/nexus-runtime/src/fit_facts.rs`, `claude-rust/core/src/hub.rs`, `claude-rust/core/src/hub_shelf.rs`, `claude-rust/core/src/hub_bridge.rs`, `crates/nexus-runtime/src/fit_route_http.rs` | 2026-12-26 |
| `gpu-safety` | Keeping the screen safe during GPU work | opt-in | `crates/nexus-ternary-kernels/src/gpu_safety.rs`, `crates/nexus-ternary-kernels/src/gpu_q8.rs`, `crates/nexus-gpu-backends/src/cubecl_backend.rs`, `crates/nexus-gpu-backends/src/worker.rs`, `crates/nexus-runtime/src/server/desktop_task_routes.rs`, `crates/nexus-runtime/src/gpu_diagnostic.rs` | 2026-12-26 |
| `held-tool-calls` | Tool calls that wait for your yes | opt-in | `packages/mcp-gateway/src/host/approvals.ts`, `packages/mcp-gateway/src/host/gateway-http.ts`, `crates/nexus-proxy/src/routes/tools.rs`, `crates/nexus-proxy/src/mcp_nx/exec_gate.rs`, `crates/nexus-proxy/src/mcp_nx/approval.rs` | 2026-12-26 |
| `mid-prompt-injection` | Adding text while an answer is being written | opt-in | `crates/nexus-runtime/src/engine.rs`, `crates/nexus-runtime/src/serving.rs`, `crates/nexus-runtime/src/inject_routes.rs` | 2026-12-26 |
| `model-detection-and-tagging` | Finding out what a model file really is | on | `crates/nexus-detect/src/sniff.rs`, `crates/nexus-detect/src/acquire.rs`, `crates/nexus-detect/src/zip.rs`, `crates/nexus-detect/src/registry.rs`, `crates/nexus-detect/src/record.rs`, `crates/nexus-runtime/src/tags.rs` | 2026-12-26 |
| `model-fusion` | Mixing two models into one | opt-in | `crates/nexus-runtime/src/merge_native.rs`, `crates/nexus-runtime/src/fuse_native.rs`, `crates/nexus-runtime/src/native_work.rs`, `crates/nexus-runtime/src/native_io.rs`, `crates/nexus-runtime/src/server.rs` | 2026-12-26 |
| `model-growth-fusion-dp` | Growing a model: more layers, wider layers and size limits | opt-in | `crates/nexus-runtime/src/grow_native.rs`, `crates/nexus-runtime/src/growth_limits.rs`, `crates/nexus-runtime/src/grow_nxm.rs`, `crates/nexus-runtime/src/main.rs` | 2026-12-26 |
| `native-backported-runtimes` | Running a model file without converting it first | on | `crates/nexus-ollama/src/native_weights.rs`, `crates/nexus-ollama/src/paging_guard.rs`, `crates/nexus-ollama/src/quant.rs`, `crates/nexus-runtime/src/direct_load.rs`, `crates/nexus-runtime/src/fit_facts.rs` | 2026-12-26 |
| `network-training` | Combining shared training updates when some are bad | opt-in | `crates/nexus-runtime/src/aggregate.rs`, `crates/nexus-runtime/src/aggregate_job.rs`, `crates/nexus-runtime/src/network_training.rs`, `crates/nexus-runtime/src/nxu.rs` | 2026-12-26 |
| `neuro-synaptic` | Skipping weak values inside a model layer | opt-in | `crates/nexus-runtime/src/neuro_gate.rs`, `crates/nexus-ternary-kernels/src/block_sparse.rs`, `crates/nexus-runtime/src/engine.rs` | 2026-12-26 |
| `omnimodal-cortex-mpx` | When you start to talk, the program stops talking | opt-in | `crates/nexus-runtime/src/speech_vad.rs`, `crates/nexus-runtime/src/realtime_ws.rs` | 2026-12-26 |
| `packer-memory-and-safeguards` | Shortening the output of tools | experimental | `crates/nexus-packer/src/rtk.rs`, `crates/nexus-packer/src/budget.rs`, `crates/nexus-airlock/src/lib.rs` | 2026-12-26 |
| `paged-kv-speculative-serving` | Guessing ahead from the text itself | opt-in | `crates/nexus-runtime/src/speculative.rs`, `crates/nexus-runtime/src/spec_auto_off.rs`, `crates/nexus-runtime/src/spec_adaptive.rs`, `crates/nexus-runtime/src/engine.rs` | 2026-12-26 |
| `peer-swarm` | Fetching a model in checked slices | opt-in | `crates/nexus-swarm/src/exchange.rs`, `crates/nexus-swarm/src/manager.rs`, `crates/nexus-swarm/src/settings.rs`, `crates/nexus-runtime/src/swarm_manifest.rs`, `crates/nexus-ollama/src/big_model.rs`, `crates/nexus-runtime/src/swarm_node.rs` | 2026-12-26 |
| `private-updates` | Limits and noise that protect each row of training data | opt-in | `crates/nexus-runtime/src/dp.rs`, `crates/nexus-runtime/src/dp_ledger.rs`, `crates/nexus-runtime/src/lora_train.rs`, `crates/nexus-runtime/src/main.rs` | 2026-12-26 |
| `prompt-reuse` | Reusing the start of a prompt | on | `crates/nexus-runtime/src/engine.rs`, `crates/nexus-runtime/src/server.rs` | 2026-12-22 |
| `quantised-weights` | How small packed weights get | on | `crates/nexus-ollama/src/quant.rs`, `crates/nexus-ollama/src/compiler.rs`, `crates/nexus-ollama/src/arch.rs`, `crates/nexus-runtime/src/direct_load.rs` | 2026-12-26 |
| `quick-decisions` | Yes, no or not sure in one step | opt-in | `crates/nexus-runtime/src/decision.rs`, `crates/nexus-runtime/src/decide_escalate.rs`, `crates/nexus-runtime/src/main.rs` | 2026-12-26 |
| `remembered-answers` | Remembering the answer of a tool | on | `crates/nexus-proxy/src/cache.rs`, `crates/nexus-proxy/src/routes/tools.rs`, `crates/nexus-proxy/src/executor.rs`, `crates/nexus-proxy/src/lib.rs`, `crates/nexus-proxy/src/verifier.rs` | 2026-12-26 |
| `rubiks-cube` | Sending several chats through a model that is cut into groups | experimental | `crates/nexus-runtime/src/cube.rs`, `crates/nexus-runtime/src/cube_sched.rs` | 2026-12-26 |
| `rubiks-flow-topologies` | Three ways a new token can go through the layers | opt-in | `crates/nexus-runtime/src/engine.rs`, `crates/nexus-runtime/src/speculative.rs`, `crates/nexus-runtime/src/spec_auto_off.rs` | 2026-12-26 |
| `sandbox-os-airlock` | A closed space for code from a chat | opt-in | `claude-rust/core/src/code_runner.rs`, `claude-rust/core/src/bin/nexus.rs`, `claude-rust/core/src/mcp_stdio.rs`, `claude-rust/core/src/win_sandbox.rs`, `claude-rust/core/src/work_loop.rs`, `crates/nexus-airlock/src/lib.rs` | 2026-12-26 |
| `settings-share-codes` | The settings code: 16 characters that open a stored copy | opt-in | `claude-rust/core/src/settings_share.rs`, `claude-rust/core/src/settings_pack.rs`, `claude-rust/core/src/bin/nexus-settings.rs`, `claude-ui/src/components/SettingsShare.tsx` | 2026-12-26 |
| `site-learning` | Reading a website slowly and with permission | opt-in | `crates/nexus-sitelearn/src/learner.rs`, `crates/nexus-sitelearn/src/config.rs`, `crates/nexus-sitelearn/src/ledger.rs`, `crates/nexus-sitelearn/src/robots.rs`, `crates/nexus-sitelearn/src/scope.rs`, `crates/nexus-sitelearn/src/net.rs` | 2026-12-26 |
| `sliced-execution` | Running a model that is larger than the memory | on | `crates/nexus-runtime/src/hardware.rs`, `crates/nexus-runtime/src/residency.rs`, `crates/nexus-runtime/src/server.rs` | 2026-12-26 |
| `sqlite-nx-cognitive-workspace` | Two branches of one database, and how they are joined | opt-in | `crates/nexus-runtime/src/cognitive_workspace.rs`, `crates/nexus-runtime/src/server.rs` | 2026-12-26 |
| `sweep-modes` | Reading a long document in parts, pass by pass | opt-in | `crates/nexus-runtime/src/sweep_exec.rs`, `crates/nexus-runtime/src/retrieval_settings.rs`, `crates/nexus-runtime/src/server.rs` | 2026-12-26 |
| `ternary-absmean-kernels` | Turning weights into −1, 0 and 1 | opt-in | `crates/nexus-ternary-kernels/src/grouped.rs`, `crates/nexus-ternary-kernels/src/lib.rs`, `crates/nexus-ternary-kernels/src/simd.rs`, `crates/nexus-ollama/src/compiler.rs` | 2026-12-26 |
| `tool-pipeline` | The checks before a tool call runs | opt-in | `crates/nexus-proxy/src/routes/tools.rs`, `crates/nexus-proxy/src/verifier.rs`, `crates/nexus-proxy/src/failure_memory.rs`, `crates/nexus-proxy/src/server.rs`, `crates/nexus-proxy/src/lib.rs` | 2026-12-26 |

`site/tools/fixtures/example-lab.js` is a copy of one spec used only by the tests. It is not a lab of this site.

## How to change it

- Add a lab: follow [features/site-visual-lab.md](../features/site-visual-lab.md#4-how-to-use-it), then
  add its row to the table above.
- Change a model: read the cited source again, change the model, work the examples in `checks` again by hand, and
  run `node site/tools/check-labs.mjs --write --only <id>`.
- Remove a lab: delete the spec, both scene files, the page file `site/content/lab/<id>.page`, the id in both
  allow-lists in `boot.js` and any `lab:` line in another page that names it, and remove its row from the table
  above.
- The two scene files and the page file of a lab are generated. Never edit the scene files by hand. In the page
  file only the `group` and `order` lines are yours to change.

## Risks of getting it wrong

- A model that does not follow the code tells readers something false about the project. The checks reduce this
  risk. They do not remove it: a reviewer has to compare the model with the cited source.
- A status of `on` for a feature that is off by default, or anything but `planned` for a feature that has no
  code, misleads readers about what ships.
- A spec is code that runs in every reader's browser. It must stay pure arithmetic and text. The checker refuses
  the obvious ways out, and review has to catch the rest.
- A lab id added to the allow-lists in `boot.js` without a scene file gives a lab page that cannot load.
