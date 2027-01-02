# What a person can really use: fourth mode, all 14 domains

Date: 2026-12-26. Code: commit 64015d2e with main fa87e122.

**Decision of the owner, 2026-12-26:** rows that rest only on tests become partial, the total stays 16,860, and finishing
means connecting the repeat copies too. The marks follow from
[`fourth-mode-cap-reach.json`](../track2/fourth-mode-cap-reach.json), which starts with the rows listed here. The text below is
the audit as it was written, before that decision; its proposal to drop copies was not taken.

"Rests only on tests" means that nothing the shipped programs run reaches the code the row's test
checks. It does not mean the code is wrong: the tests pass.

## All 14 domains together

Of 16,619 ticked rows, **2,236 are reached by the product, 23 partly, and 14,360 rest only on tests**. 2,109 of the reached rows are Domain XIV, whose tests all go through the real server. Outside XIV, 127 of 14,510 rows are reached. The first part below covers I to V and IX to XIII; VI, VII, VIII and XIV follow under "Second part".

## First part: Domains I to V and IX to XIII

Of 11,183 ticked rows, **71 are reached by the product, 9 partly, and 11,103 rest only on tests** (99.3%). All 9,800 ticked deep-grid rows are in the last group.

| Domain | Ticked | Reached | Partly | Only tests | Recommendation |
|---|---:|---:|---:|---:|---|
| I | 1,340 | 7 | 0 | 1,333 | connect the base rows, mark the rest partial |
| II | 1,117 | 9 | 1 | 1,107 | connect the base rows, mark the rest partial |
| III | 1,117 | 1 | 0 | 1,116 | mark partial |
| IV | 1,117 | 6 | 0 | 1,111 | connect the base rows, mark the rest partial |
| V | 1,117 | 4 | 1 | 1,112 | connect the base rows, mark the rest partial |
| IX | 1,117 | 13 | 2 | 1,102 | connect the base rows, mark the rest partial |
| X | 1,117 | 8 | 1 | 1,108 | connect the base rows, mark the rest partial |
| XI | 1,117 | 22 | 4 | 1,091 | connect the base rows, mark the rest partial |
| XII | 907 | 1 | 0 | 906 | mark partial |
| XIII | 1,117 | 0 | 0 | 1,117 | connect the base rows, mark the rest partial |
| **Sum** | **11,183** | **71** | **9** | **11,103** | |

Even for the reached rows the evidence test mostly calls the function directly. Only 8 of the 71 have an evidence test that goes through the route or the running program (CAP-114, CAP-358, CAP-363, CAP-383, CAP-395, CAP-423, CAP-435, CAP-439). By the tick rule of today's audit the other reached rows still need such a test.

## By kind of row

Base = the 40 named features of a domain. Profile = a feature times a quality ("Profile 1"). Deep = 5 engines x 8 copies x 25 qualities.

| Domain | Base: ticked / reached / partly / only tests | Profile: ticked / reached / only tests | Deep: ticked / reached |
|---|---|---|---|
| I | 40 / 7 / 0 / 33 | 300 / 0 / 300 | 1,000 / 0 |
| II | 40 / 5 / 1 / 34 | 77 / 4 / 73 | 1,000 / 0 |
| III | 40 / 1 / 0 / 39 | 77 / 0 / 77 | 1,000 / 0 |
| IV | 40 / 6 / 0 / 34 | 77 / 0 / 77 | 1,000 / 0 |
| V | 40 / 4 / 1 / 35 | 77 / 0 / 77 | 1,000 / 0 |
| IX | 40 / 13 / 2 / 25 | 77 / 0 / 77 | 1,000 / 0 |
| X | 40 / 8 / 1 / 31 | 77 / 0 / 77 | 1,000 / 0 |
| XI | 40 / 17 / 4 / 19 | 77 / 5 / 72 | 1,000 / 0 |
| XII | 39 / 1 / 0 / 38 | 68 / 0 / 68 | 800 / 0 |
| XIII | 40 / 0 / 0 / 40 | 77 / 0 / 77 | 1,000 / 0 |

## Recommendation per domain

- **I: connect the base rows, mark the rest partial.** The converter and the .nxm v2 reader/loader are live hosts for paging, Merkle checks, encryption and recovery.
- **II: connect the base rows, mark the rest partial.** The sweep routes are live; the SQLite cursor, atomic checkpoint, findings ledger, saturation stop and presets can go into them.
- **III: mark partial.** Most of these (BLT, Coconut, Titans, TTT, NSA) need a model trained with them, so there is no live path to connect to yet. For MLA and gated DeltaNet the inference engine has its own separate, live code; those rows could be tested against that code instead.
- **IV: connect the base rows, mark the rest partial.** The growth and training routes are live hosts for the ledger, router calibration, curriculum and certificates.
- **V: connect the base rows, mark the rest partial.** Model conversion is live; pruning, vocabulary alignment, provenance chain and scorecards belong there.
- **IX: connect the base rows, mark the rest partial.** 13 traps and checks already have a route. Edits, units, stream airlock and contrastive decoding can join the live answer path.
- **X: connect the base rows, mark the rest partial.** The provenance, approval and calibration parts have live hosts (tool approvals, answers, the calibration ledger).
- **XI: connect the base rows, mark the rest partial.** Best connected domain. Dreaming, interrupt, overload split, tree drafts, leases and hypotheses still need a caller.
- **XII: mark partial.** Only the airlock binary check is live. There is no running video, desktop or sensor stream to connect the world-state engines to; the file parsers could get a command.
- **XIII: connect the base rows, mark the rest partial.** The audits, fuzz and review engines take a code folder and return findings, so one command or tool can really use them. Nothing calls them today.

For all ten domains:
- **Deep rows: mark partial.** Their text says a quality is enforced "within" an engine, so a route that runs one cell on demand would not make them true.
- **Deep copies #2 to #8: drop from the total (owner's decision).** The eight copies are the same code with another random seed and other numeric settings. That is 7 of every 8 deep rows: 8,575 of the 9,800 ticked ones.
- **Profile rows: mark partial.** The frame, savepoint, canary, tenant and power wrappers are applied by the test, not by the product. The exceptions are the live-telemetry rows listed below, where the product itself publishes the event.
- **Do not write one demo route per grid.** It would raise the count without giving anybody a new ability.

## Rows that are reached

- I: reached 3, 4, 6, 11, 12, 14, 15
- II: reached 43, 44, 46, 48, 71, 901, 902, 903, 907; partly 45
- III: reached 114
- IV: reached 121, 122, 125, 133, 138, 145
- V: reached 163, 164, 181, 188; partly 184
- IX: reached 321, 322, 323, 326, 331, 332, 333, 334, 339, 344, 345, 348, 358; partly 352, 355
- X: reached 362, 363, 365, 368, 380, 381, 383, 395; partly 376
- XI: reached 401, 402, 403, 404, 405, 406, 412, 413, 414, 417, 421, 423, 424, 429, 430, 435, 439, 1594, 1595, 1596, 1597, 1601; partly 426, 427, 431, 436
- XII: reached 441
- XIII: reached none

## Module by module (nexus-runtime)

"Unused" is the share of the module's public functions that no shipped program can reach. A module at 100% has no caller except its tests and other unused modules. The share is by function name, so a common name such as `new` can blur it by a few percent.

| Module | Public functions | Unused | Called by live code in |
|---|---:|---:|---|
| anchor_subspace | 11 | 18% | xiv_models |
| context_fold | 11 | 100% | nothing |
| dreaming | 19 | 84% | main |
| energy_task | 10 | 50% | xiv_routes |
| fourth_mode | 59 | 16% | cognitive_workspace, dataset_ledger_export, fourth_mode_api, fourth_mode_routes, fourth_mode_traps, fourth_mode_typed_output and more |
| fourth_mode_api | 5 | 0% | server, xiv_schemas |
| fourth_mode_assimilation | 40 | 97% | xiv_linearize, xiv_models |
| fourth_mode_assurance | 28 | 64% | diagnostics_store, engine, linger, main, neuro_frame_reuse, neuro_token_reuse and more |
| fourth_mode_audit_slices | 10 | 100% | nothing |
| fourth_mode_backbones | 68 | 97% | fourth_mode_growth |
| fourth_mode_confidence_stream | 4 | 0% | server |
| fourth_mode_core | 54 | 83% | dreaming, fourth_mode_api, fourth_mode_xiv_api, xiv_growth |
| fourth_mode_decode_controls | 11 | 90% | xiv_routes4 |
| fourth_mode_deep_grid | 62 | 100% | nothing |
| fourth_mode_deep_i_ii | 30 | 100% | nothing |
| fourth_mode_deep_record | 5 | 100% | nothing |
| fourth_mode_dmabuf | 4 | 100% | nothing |
| fourth_mode_domains | 48 | 91% | fourth_mode_routes, server |
| fourth_mode_gpu_coexec | 7 | 100% | nothing |
| fourth_mode_gpu_texture | 20 | 100% | nothing |
| fourth_mode_grid | 36 | 100% | nothing |
| fourth_mode_growth | 68 | 88% | xiv_engine_host, xiv_growth, xiv_routes, xiv_routes3 |
| fourth_mode_hoare | 24 | 100% | nothing |
| fourth_mode_hw | 45 | 100% | nothing |
| fourth_mode_iii_v_closure | 87 | 94% | firing_capture, xiv_growth |
| fourth_mode_iii_v_deep | 14 | 100% | nothing |
| fourth_mode_ix_x_deep | 2 | 100% | nothing |
| fourth_mode_nli | 8 | 37% | sweep_exec, sweep_plus |
| fourth_mode_pcie | 25 | 100% | nothing |
| fourth_mode_profile_qualities | 15 | 100% | nothing |
| fourth_mode_profiles | 18 | 100% | nothing |
| fourth_mode_provenance | 55 | 92% | fourth_mode_assurance, xiv_routes |
| fourth_mode_routes | 2 | 0% | server, xiv_schemas |
| fourth_mode_safeguards | 14 | 7% | main, remote_records, server, xiv_engine_host |
| fourth_mode_swe_advisors | 24 | 91% | nothing |
| fourth_mode_swe_audit | 37 | 100% | nothing |
| fourth_mode_swe_harness | 25 | 100% | nothing |
| fourth_mode_sweep_engine | 40 | 90% | fourth_mode_api, xiv_schemas |
| fourth_mode_sweep_finish | 19 | 100% | nothing |
| fourth_mode_traps | 34 | 61% | fourth_mode_assurance, fourth_mode_routes |
| fourth_mode_type_trap | 6 | 100% | nothing |
| fourth_mode_typed_output | 40 | 72% | fourth_mode_assurance, fourth_mode_confidence_stream, fourth_mode_routes, fourth_mode_traps |
| fourth_mode_webgpu_paging | 13 | 100% | nothing |
| fourth_mode_world_docs | 13 | 100% | nothing |
| fourth_mode_world_dwarf | 5 | 100% | nothing |
| fourth_mode_world_parsers | 33 | 100% | nothing |
| fourth_mode_world_state | 70 | 100% | nothing |
| fourth_mode_world_swe_deep | 17 | 100% | nothing |
| fourth_mode_world_swe_profiles | 13 | 100% | nothing |
| fourth_mode_world_vision | 37 | 100% | nothing |
| fourth_mode_xi_deep | 2 | 100% | nothing |
| fourth_mode_xiv_api | 35 | 0% | server, xiv_engine_host, xiv_schemas |
| goal_runner | 4 | 100% | nothing |
| idle_suspend | 18 | 16% | request_cancel, server, xiv_routes3 |
| interrupt | 9 | 100% | nothing |
| latent_bus | 9 | 11% | server, slice_pipe, xiv_engine_host, xiv_routes2, xiv_schemas |
| notify_push | 13 | 15% | server |
| overload | 5 | 100% | nothing |
| power_budget | 5 | 40% | xiv_engine |
| proprioception | 12 | 100% | nothing |
| qos | 7 | 28% | dreaming, engine, gemma3n, lmstudio_ws, server, sweep_plus |
| ram_ceiling | 3 | 0% | media_plan_route, server |
| repro_capsule | 7 | 42% | repro_route |
| sentinel | 10 | 80% | xiv_routes2 |
| shadow_clone | 5 | 100% | nothing |
| slice_pipe | 3 | 33% | xiv_routes2 |
| tenancy | 16 | 37% | xiv_routes2 |
| tree_spec | 4 | 100% | nothing |
| uncertainty | 8 | 75% | xiv_epistemic, xiv_growth |

## How it was checked

1. Each ticked row was matched to its evidence test (docs/track2/fourth-mode-cap-evidence.json and the test comments).
2. In a throwaway copy, every module of nexus-runtime was made private and the shipped entry points were the only public parts: `nexus-runtime` (server, all routes, all commands), `nexus-fit`, `nexus-mirage`, `nexus-s2-converter`, the helper functions of `nexus-docconv`, and the one function nexus-proxy uses. The Rust compiler then lists every function none of them can reach. This is a compiler result, not a text search.
3. The route `capabilities/verify` runs one fixed self-test per domain on built-in numbers. It was taken out before the final compile, because it would have made 21 types and functions look used. The format self-check on made-up data was not counted either.
4. The functions each test calls, through its helpers, were compared with that list. All base rows with mixed results and all profile groups were then sorted by hand.
5. Rows whose test is in another crate (nexus-ollama, nexus-proxy, nexus-packer, nexus-store, nexus-airlock, nexus-zk-audit; 31 rows) were checked by searching for callers, which is weaker.

## Limits

- "Reached" is generous: a live caller exists, possibly behind a switch or in part. It is not proof that the whole row text is true.
- The compiler counts a trait implementation as used when the trait is, so the real number of unused functions can be a little higher.
- Linux build with default features. The opt-in FUSE mount (CAP-200) was counted as only tests, because no command starts it.
- A feature could exist a second time under another name in the desktop app, the P2P network or TypeScript code. That was not searched. The same holds inside the runtime: a row is judged by the code its own test checks, and a few features (MLA, gated DeltaNet, request cancel) also have separate live code.
- Base-row sorting is a judgement from the row title and the functions; a few rows could move by one group.

## Second part: Domains VI, VII, VIII and XIV

| Domain | Ticked | Reached | Partly | Only tests | Recommendation |
|---|---:|---:|---:|---:|---|
| VI | 1,093 | 20 | 6 | 1,067 | connect the network layer and the base rows, mark the rest partial |
| VII | 1,117 | 27 | 3 | 1,087 | connect the base rows, mark the rest partial |
| VIII | 1,117 | 9 | 5 | 1,103 | connect the base rows, mark the rest partial |
| XIV | 2,109 | 2,109 | 0 | 0 | keep the ticks |
| **Sum** | **5,436** | **2,165** | **14** | **3,257** | |

| Domain | Base: ticked / reached / partly / only tests | Profile: ticked / reached / only tests | Deep: ticked / reached |
|---|---|---|---|
| VI | 40 / 11 / 6 / 23 | 77 / 9 / 68 | 976 / 0 |
| VII | 40 / 11 / 3 / 26 | 77 / 16 / 61 | 1,000 / 0 |
| VIII | 40 / 7 / 5 / 28 | 77 / 2 / 75 | 1,000 / 0 |
| XIV | 40 / 40 / 0 / 0 | 70 / 70 / 0 | 1,999 / 1,999 |

### VI, knowledge mesh (off until nexus-mesh.toml says enabled = true)

- Reached: CAP-201, 206, 207, 210, 211, 215, 221, 224, 232, 238, 240; profile 1172, 1176, 1185, 1187, 1188, 1192, 1197, 1203, 1208. These go through the mesh routes, the skill routes or the `nexus-mesh` command.
- Partly: CAP-202, 203, 204, 205, 208, 217. The receiving side or the certificate command is live, the sending side or the handshake is not.
- **Two large gaps.** No shipped program ever starts the peer connection (Noise transport and gossip), although the config accepts `noise_ik`. And no shipped program adds a fact or a dataset row to the mesh, so today only skill capsules can be shared, by route or bundle file.
- CAP-225, 236 and 280 (VII) need build switches (`zk`, `tpm`, `sqlite-nx`) that no shipped build turns on.
- CAP-209: the evidence test checks an old copy; the skill import has its own live quarantine. The row could be tested against that.

### VII, database (most of it off until NEXUS_SQLITE_NX=1)

- Reached: CAP-242, 243, 253, 258, 262, 267 through `/v1/nexus/db`; CAP-248, 250, 251, 252, 273 in the normal product; profile 1255, 1256, 1257, 1259, 1261 (refusal before running), 1271, 1272, 1273, 1275, 1277 (time limits), 1287 to 1291 and 1293 (telemetry).
- Partly: CAP-246 (code twin yes, taint flows no), 247 (re-index by route, no hook on save), 256 (dry run yes, sign-off and apply no).
- The deep-grid engines are written inside the test file, so no program can contain them.

### VIII, tool layer (most of it off until NEXUS_MCP_NX=1 or NEXUS_MCP_NX_EXEC=1)

- Reached: CAP-284, 285, 289, 296, 306, and 292 and 320 in the desktop app; profile 1352, 1353.
- Partly: CAP-287 (only for the browser program), 291 (failure memory yes, the corrective gate no), 297 (synthesis yes, mounting the tool no), 299 (quarantine wrapping yes, taint guard no), 302 (one reference yes, whole arguments no).
- Some untested-here features have separate live code: tool routing (282), result cache (290), and the TypeScript gateway for allow lists, SSE limits and admission (286, 288, 315). Their rows could be tested against that code.
- The deep-grid engines are written inside the test file here too.

### XIV, developer API

Every evidence test starts the real server or proxy and sends HTTP requests. Many qualities are opt-in per request header or NEXUS_XIV_ switch; the switches the tests set directly also exist as settings. This part checks that rows are reachable, not again that each answer is right.

### Method for the second part

Same as above, with nexus-mesh compiled as a private part of nexus-runtime (its own command included) and the database engine as a private part of nexus-proxy. nexus-store, nexus-airlock, nexus-packer, nexus-federation and the desktop app were checked by text search, which is weaker.
