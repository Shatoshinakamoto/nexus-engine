# Fourth mode Domain XI base capabilities (2026-12-08 batches)

Code in `crates/nexus-runtime/src/`; tests (`cap429_*`, `cap432_*`, `cap434_*`, `cap438_*`, `cap440_*`) in
`crates/nexus-runtime/tests/fourth_mode_cap_contracts.rs`; run folders in
[fourth-mode-verification.md](fourth-mode-verification.md). No new third-party crates (runtime now also
depends on the workspace crate `nexus-store`).

## CAP-429 Cross-turn latent scratchpad (`fourth_mode.rs`)
- **What/how:** 8 latent register slots (`d_anchor` wide, 1..=512, `CognitiveGitRepo::with_scratchpad_dim`)
  live in every cognitive commit. `write_scratchpad(&[(slot, vec)])` ends a turn with a new content-addressed
  child commit; forks carry the registers; `revert` restores them exactly; `merge` interpolates them with the
  same Fisher weight as the SSM state; the repo serialises with them.
- **Security:** slot < 8, exact width, finite values, at most 8 writes (CWE-20, CWE-682, CWE-400); the
  registers are part of the commit id, so a changed register cannot keep an old id (CWE-345).
- **Use:** `repo.write_scratchpad(&[(1, z1)])?; repo.scratchpad(&repo.head_commit_id)?`.
- **Limits:** the registers are stored, not yet produced by a model head (the caller supplies the vectors).

## CAP-432 Ephemeral shadow-clone testing (`shadow_clone.rs`)
- **What/how:** `shadow_test(repo, base, v1, v2, prompt, eval)` forks `shadow-a`/`shadow-b`, verifies both
  `.nxdelta` overlays against the base digest, and runs both branches concurrently on one `SharedBase`;
  untouched tensors are borrowed (same memory), touched ones are materialised per branch. `discard` returns HEAD.
- **Security:** overlays chain-verified first (NIST SI-7, CWE-345); base only borrowed immutably (CWE-362/664);
  prompt <= 64 KiB, <= 4096 tensors (CWE-400).
- **Limits:** the evaluator is the caller's model step; desktop A/B view not built.

## CAP-434 Environment context register (`env_register.rs`)
- **What/how:** `EnvRegister::detect(workspace, utc_offset_min)` reads OS, arch, `SHELL`/`ComSpec`, `TZ` or
  `/etc/localtime`, `LC_ALL`/`LANG` and the clock; `encode()` gives 16 `u32` slots (lossless `decode()`), and
  `render()` one 11-field line for the prompt's state section instead of prose.
- **Security:** the workspace path never leaves the process: only 8 bytes of SHA-256(path) (CWE-200); shell,
  locale, OS, arch from allow-lists; zone names `[A-Za-z0-9_+/-]{1,40}` (CWE-20, CWE-117: injected text becomes
  `UTC`/`other`); UTC offset bounded.
- **Limits:** the UTC offset comes from the caller (desktop clock API); zone names longer than 28 bytes do not fit.

## CAP-438 Overnight goal runner (`goal_runner.rs`)
- **What/how:** `GoalEnvelope { goal, max_wall_hours, max_watt_hours, max_steps, allowed_tools,
  staging_branch_only, stop_on_all_tests_green }` signed with the owner's Ed25519 key (`sign`); `run_goal`
  verifies the signature, then runs one agent (`/goal`) or several in turn (`/teamwork`), checking every
  budget and rule BEFORE each action; stops on green tests.
- **Security:** CWE-347/CWE-862 (signed policy, trusted key only), NIST AC-6 (deny-by-default tool classes
  `readonly|sandbox_test|edit_staging|network_fetch|shell`, writes only to `staging/...`, no `..`), CWE-400
  (wall, Wh, step caps; NaN energy counts as over budget).
- **Limits:** the energy meter is supplied by the caller (RAPL/battery reader: PC check); no `/goal` slash
  command UI yet.

## CAP-440 Graceful degradation hierarchy (`degradation.rs`)
- **What/how:** `Ladder::serve(request, free_mb, executor, store)` tries Mode 4 -> 3 -> 2 -> 1 (RAM needs
  8192/2048/512/160 MB by default), skipping modes that do not fit and falling through on failure, then answers
  from the read-only evidence store (`NexusStore::recall_memories`, FTS5 + deterministic embeddings).
  `serve_live` uses the measured free RAM (unknown = 0, evidence only).
- **Security:** never starts a mode above headroom (CWE-400); parameterised FTS5 search (CWE-89); failure
  reasons stripped of control characters and capped at 200 bytes (CWE-117/CWE-209); evidence tier read-only.
- **Limits:** RAM needs are policy defaults; callers with measured model sizes pass their own `need_mb`.

## CAP-409 Tree-based speculative verification (`tree_spec.rs`)
- **What/how:** a `DraftTree` (parent links, at most 64 nodes / depth 32) gets a tree attention mask (each node sees
  only its ancestors); `verify_tree(prefix, tree, verifier)` checks every branch in one pass through a
  `TreeVerifier` and keeps the longest accepted path plus the verifier's bonus token. Publishes `tree_spec.verify`.
- **Security:** parent indices must point backwards (no cycles, CWE-835); node and depth caps bound the mask size
  (CWE-400); malformed trees are refused before any model call.

## CAP-427 Energy per verified task (`energy_task.rs`)
- **What/how:** `RaplMeter` reads Linux powercap RAPL counters (`/sys/class/powercap/intel-rapl:*/energy_uj`,
  read-only) and handles counter wrap-around with `max_energy_range_uj`; `meter_task` measures one task;
  `EnergyLedger` keeps joules per verified answer per route and `best_route` picks the cheapest route with enough
  verified answers.
- **Security:** read-only sysfs, numeric parsing only (CWE-20); no RAPL = no number (never invented). On many
  systems `energy_uj` is root-only (a side-channel mitigation); the meter then reports unavailable.
- **PC check:** FM-PC-XI-10 covers Windows power (no RAPL there).

## CAP-428 Pluggable cognitive scheduler (`cognitive_scheduler.rs`)
- **What/how:** `CognitiveScheduler` trait with built-in `TopK` and `RoundRobin`; user policies are WebAssembly
  modules run by `WasmScheduler` in wasmi. `SchedulerRegistry::select` validates every answer (in range, unique,
  at most k) and `quorum` uses the policy to pick a winning vote.
- **Security:** no host imports at all (a module that imports anything is refused, CWE-94), module size 256 KiB,
  fuel 100,000 per call and a 1 MiB memory cap (CWE-400); invalid output fails closed.
- **Dependencies:** wasmi =2.0.5 (already pinned for nexus-proxy), wat =1.264.0 tests only. OSV 2026-12-08: clean.

## CAP-433 Hierarchical streaming (`hier_stream.rs`)
- **What/how:** `publish` sends the executive summary first and archives each detail section as an artifact with
  handle `art_proof_<24 hex>` (SHA-256 prefix of the body); `expand` loads a handle on request and re-hashes it;
  `HierStream` yields frames in request order.
- **Security:** handles are validated against a strict pattern before lookup (CWE-20); a body whose hash does not
  match its handle is refused (tamper evidence, CWE-345).

## Troubleshooting
- `goal runner: provenance: untrusted signer`: the envelope was signed by another key.
- `shadow clone: ... overlay belongs to a different base file`: the `.nxdelta` was made for other weights.
- `env register: time-zone name longer than 28 bytes`: pass a shorter IANA name.
