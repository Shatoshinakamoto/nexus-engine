# Engine modules that nothing uses yet (2026-12-26)

**What this is:** source modules of the engine that are compiled, but that no program, route, page or other module calls.
Many of them have good tests. A person who uses NEXUS gets nothing from them until something calls them, so a roadmap
row that says "built" because of such a module is only half true. Row: PRC-78 in
[the closure page](../roadmap/PARTIAL-ROW-CLOSURE-2026-12-12.md).

**How the list was made:** first by hand at commit `fcc344719` (53 modules), then by
[`scripts/unused-modules.py`](../commands/unused-modules.md), which found the same 53 and 12 more that only examples, tests
or comments mention. The script runs in CI. It misses a module that is used only by another one on this list, so look
before you act on a row.

**In the source:** every module here starts with a line "Not connected (PRC-78)".

**What to do with a module:** connect it (a route, a page or a caller, and a test through that way; row PRC-80), then remove
the line from its header. Do not delete it because of this list: the owner's rule is
to drop nothing for lack of speed gain.

| Crate | Module | Lines | Since | Test files that use it | Ids in its header |
|---|---|---|---|---|---|
| nexus-detect | `capability_status` | 477 | 2026-11-26 | 1 | UNX-SR-09, UNX-TAX-10 |
| nexus-runtime | `decode_loop` | 590 | 2026-11-26 | 0 | CB-01, DL-01, PA-01, PA-02, PKV-01 |
| nexus-detect | `hub_tags` (connected 2026-12-26) | 340 | 2026-11-26 | 0 | UNX-SEC-09, UNX-SR-12, UNX-TAX-08 |
| nexus-detect | `wave2` (connected 2026-12-26, single files) | 1,090 | 2026-11-27 | 0 | UNX-FMT-09, UNX-FMT-10, UNX-SR-01, UNX-SR-03, UNX-SR-04 |
| nexus-runtime | `production_routes` | 192 | 2026-11-28 | 0 | UNX-API-06, UNX-API-16, UNX-RUN-20, UNX-RUN-27 |
| nexus-ollama | `nxm_segment_crypto` | 374 | 2026-12-07 | 1 | CAP-028 |
| nexus-p2p-core | `master_list` | 638 | 2026-12-07 | 1 | ADR-032 |
| nexus-runtime | `fourth_mode_world_docs` | 1,710 | 2026-12-08 | 1 | CAP-448, CAP-465, CAP-478, PC-XII-2 |
| nexus-runtime | `fourth_mode_xi_deep` | 1,232 | 2026-12-08 | 2 | - |
| nexus-runtime | `fourth_mode_ix_x_deep` | 1,433 | 2026-12-08 | 2 | CAP-125, CAP-321, CAP-324, CAP-325, CAP-327 |
| nexus-runtime | `fourth_mode_iii_v_deep` | 2,047 | 2026-12-08 | 2 | - |
| nexus-runtime | `cognitive_scheduler` | 239 | 2026-12-08 | 1 | CAP-428 |
| nexus-runtime | `hier_stream` | 190 | 2026-12-08 | 1 | CAP-433 |
| nexus-runtime | `tree_spec` | 158 | 2026-12-08 | 1 | CAP-409 |
| nexus-runtime | `context_fold` | 488 | 2026-12-08 | 1 | CAP-088, CAP-091, CAP-415, CAP-437 |
| nexus-runtime | `env_register` | 315 | 2026-12-08 | 1 | CAP-434 |
| nexus-runtime | `goal_runner` | 234 | 2026-12-08 | 1 | CAP-438 |
| nexus-runtime | `shadow_clone` | 195 | 2026-12-08 | 1 | CAP-432 |
| nexus-catdb | `cnb_tree` | 775 | 2026-12-09 | 0 | DBA-6 |
| nexus-ollama | `dbrt_moe` | 624 | 2026-12-09 | 0 | DBA-7 |
| nexus-ollama | `nxm_dbrt_segments` | 377 | 2026-12-09 | 0 | DBA-8, EMB-14 |
| nexus-mesh | `zkreceipt` | 217 | 2026-12-12 | 1 | CAP-225 |
| nexus-runtime | `swarm_experts` | 238 | 2026-12-12 | 1 | PRC-35, SWM-17 |
| nexus-runtime | `swarm_train_agg` | 348 | 2026-12-12 | 1 | NT-04, PRC-37, SWM-19 |
| nexus-runtime | `heal_distil` | 355 | 2026-12-16 | 0 | MBT-7, MBT-8 |
| nexus-catdb | `security_pack` | 327 | 2026-12-16 | 0 | NTI-142 |
| nexus-runtime | `northpole_colibri_v2` | 108 | 2026-12-17 | 0 | - |
| nexus-runtime | `colibri_northpole_scheduler` | 127 | 2026-12-17 | 0 | - |
| nexus-runtime | `universal_matrix` | 223 | 2026-12-17 | 0 | - |
| nexus-ollama | `nfl_formats` | 901 | 2026-12-17 | 0 | NFL-1, NFL-15, NXDB-60 |
| nexus-runtime | `dynamic_slicing_and_tokens` | 410 | 2026-12-17 | 0 | - |
| nexus-runtime | `ecosystem_interop_and_mesh` | 344 | 2026-12-17 | 0 | - |
| nexus-ollama | `moe_engram_converter` | 697 | 2026-12-17 | 0 | - |
| nexus-runtime | `inkling2_looped` | 130 | 2026-12-17 | 0 | NTI-17 |
| nexus-runtime | `rewind_fork_repair` | 114 | 2026-12-17 | 0 | RTM-17 |
| nexus-runtime | `polyglot_p2p_and_dreaming` | 107 | 2026-12-17 | 0 | - |
| nexus-runtime | `evidence_gate` | 658 | 2026-12-20 | 0 | CA-2 |
| nexus-runtime | `guard_override_ttl` | 620 | 2026-12-20 | 0 | - |
| nexus-swarm | `mdns_discovery` | 485 | 2026-12-20 | 0 | - |
| nexus-airlock | `execution_boundary` | 279 | 2026-12-24 | 1 | CCR-6, SBX-05 |
| nexus-proxy | `workflow_guard` | 480 | 2026-12-24 | 0 | WFR-7, WFR-8, WFR-9 |
| nexus-runtime | `farm_placement` | 397 | 2026-12-25 | 0 | MDC-15, MDC-SR-7 |
| nexus-runtime | `numa_pools` | 287 | 2026-12-25 | 0 | CCR-1, MDC-1, MDC-2, MDC-3, MDC-SR-8 |
| nexus-runtime | `superposed_drafts` (connected 2026-12-26) | 236 | 2026-12-25 | 0 | RTM-13, RTM-6 |
| nexus-runtime | `width_submodel` (connected 2026-12-26) | 205 | 2026-12-25 | 0 | RCR-9 |
| nexus-runtime | `workflow_stations` (removed 2026-12-26) | 328 | 2026-12-25 | 0 | CCR-1, RTM-15 |
| nexus-runtime | `merge_probe` (connected 2026-12-26) | 365 | 2026-12-25 | 0 | NXDB-73, NXDB-96 |
| nexus-router9 | `litellm_catalog` | 153 | 2026-12-26 | 0 | ECO-REF-03 |
| nexus-runtime | `ablation_adapter` | 251 | 2026-12-26 | 0 | ABLT-03, NTI-154 |
| nexus-bench | `hyperbolic_recall` | 195 | 2026-12-26 | 0 | MATH-3D-03 |
| nexus-runtime | `ablation_eval` | 315 | 2026-12-26 | 0 | ABLT-05, NTI-154 |
| nexus-runtime | `agent_prompt_guards` | 89 | 2026-12-26 | 0 | NTI-111, NTI-144 |
| nexus-runtime | `engine_allowlist` | 187 | 2026-12-26 | 0 | ALR-3 |
| nexus-detect | `task_roles` (connected 2026-12-26) | 463 | 2026-11-26 | 0 | UNX-TAX-11 |
| nexus-mesh | `hwdb` | 191 | 2026-12-19 | 1 | CAP-236, CAP-280 |
| nexus-runtime | `degradation` | 222 | 2026-12-08 | 2 | CAP-440 |
| nexus-runtime | `overload` | 321 | 2026-12-08 | 1 | CAP-416 |
| nexus-runtime | `fourth_mode_deep_i_ii` | 1,424 | 2026-12-08 | 1 | CAP-1861 |
| nexus-runtime | `fourth_mode_gpu_coexec` | 442 | 2026-12-12 | 6 | CAP-1638 |
| nexus-runtime | `sd_resume` | 134 | 2026-12-21 | 1 | NXDB-41 |
| nexus-runtime | `ogec_barge` | 172 | 2026-12-01 | 1 | OGEC-5 |
| nexus-runtime | `ogec_sampler` | 302 | 2026-12-01 | 2 | OGEC-2 |
| nexus-runtime | `ogec_video` | 1,448 | 2026-12-05 | 1 | OGEC-9 |
| nexus-runtime | `p2pg_latent` | 222 | 2026-12-08 | 1 | - |
| nexus-runtime | `swarm_profile` | 82 | 2026-12-07 | 1 | SWM-17 |
| nexus-runtime | `layer_probe` | 133 | 2026-12-26 | 0 | SWP-W1, SWP-W5 |
| nexus-runtime | `audio_decoder_ring` | 203 | 2026-12-30 | 0 | RCR-12 |
| nexus-runtime | `browser_agent_loop_guards` | 980 | 2027-01-01 | 0 | NTI-132, NTI-133, NTI-134 |
| nexus-runtime | `cap_mamba_capsule_sneakernet` | 940 | 2027-01-01 | 0 | - |
| nexus-runtime | `cap_route_invariants_matrix` | 902 | 2027-01-01 | 0 | - |
| nexus-runtime | `cap_seg6_dmabuf_ingestion` | 1,291 | 2027-01-01 | 0 | FLM-05 |
| nexus-runtime | `early_exit_and_prefetch` | 696 | 2027-01-01 | 0 | FLM-05, SWP-7 |
| nexus-runtime | `engine_wave4_track2_contracts` | 1,286 | 2027-01-01 | 0 | FLM-05 |
| nexus-runtime | `error_cluster_and_blackboard` | 963 | 2027-01-01 | 0 | EMB-12, EMB-9, LRN-10 |
| nexus-runtime | `eval_cache` | 163 | 2026-12-31 | 0 | - |
| nexus-runtime | `flow_matching_schedule` | 149 | 2026-12-30 | 0 | OGEC-8 |
| nexus-runtime | `hybrid_state_carry` | 176 | 2026-12-30 | 0 | - |
| nexus-runtime | `mcp_benchmark` | 310 | 2026-12-29 | 0 | NMCP-03 |
| nexus-runtime | `native_mcp_core` | 634 | 2026-12-30 | 0 | NMCP-04 |
| nexus-runtime | `native_mcp_dispatch` | 242 | 2026-12-30 | 0 | NMCP-02, NMCP-06, NMCP-07 |
| nexus-runtime | `native_mcp_os` | 347 | 2026-12-30 | 0 | NMCP-05 |
| nexus-runtime | `notebook_retrieval_bm25` | 927 | 2027-01-01 | 0 | NTI-107, NTI-114, NTI-146 |
| nexus-runtime | `open_knowledge_hygiene` | 513 | 2026-12-29 | 0 | KNOW-07 |
| nexus-runtime | `opensandbox_contract` | 432 | 2026-12-29 | 0 | ECO-REF-04 |
| nexus-runtime | `pq_artifact_envelope` | 743 | 2027-01-01 | 0 | NTI-106, NTI-54, NTI-93 |
| nexus-runtime | `raptor_and_adaptive_rag` | 912 | 2027-01-01 | 0 | - |
| nexus-runtime | `shared_prefix_gqa` | 256 | 2026-12-30 | 0 | LAT-10, RTM-10 |
| nexus-runtime | `slice_sweep_serve` | 122 | 2026-12-30 | 0 | RCR-7 |
| nexus-runtime | `spatial_datasets` | 327 | 2026-12-29 | 0 | SPATIAL-06, SPATIAL-07 |
| nexus-runtime | `spatial_eval` | 266 | 2026-12-30 | 0 | SPATIAL-07 |
| nexus-runtime | `superposed_and_self_consistency` | 687 | 2027-01-01 | 0 | FLM-05, RTM-13, RTM-6 |
| nexus-runtime | `tool_pruning_and_roster` | 835 | 2027-01-01 | 0 | NTI-12, NTI-76, NTI-9 |
| nexus-runtime | `workflow_v1_runtime` | 1,531 | 2027-01-01 | 0 | WFR-1, WFR-2, WFR-5 |

65 modules, 29,338 lines in the first list on 2026-12-26. Six of them are connected since, one was removed, and
`layer_probe` was added: 59 were left.
2027-01-02: the merge of main brought 27 more that no program calls: 86 are left. Several of their plan rows are
marked done on main; the audit of those marks is open. The last 12 rows were found by the script; for them the fifth column counts examples too.
