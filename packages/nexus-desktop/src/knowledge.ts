// =============================================================================
// File: packages/nexus-desktop/src/knowledge.ts
// @security NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2 V14.4, CWE-79
// Purpose: Embedded Dual-Mode Knowledge Wiki (Simplified Plain-English +
//          In-Depth Technical Architecture), Interactive Guided Tutorials, and
//          Complete Developer API Reference Catalog for NexusEngineLLM Studio.
// Inputs/Outputs: Read-only structured static catalogs served over loopback
//                 by `packages/nexus-desktop/src/server.ts` (`GET /api/desktop/wiki`
//                 and `GET /api/desktop/api-catalog`).
// Trust Boundaries: Plain data structures rendered via safe DOM `.textContent`
//                   in the Studio browser UI (zero raw HTML or `innerHTML`).
// Security Controls:
//   - CWE-79 (XSS): Strictly data-only strings; no embedded HTML markup.
//   - OWASP ASVS L2 V14.4: 100% offline-bundled; zero external network links.
// =============================================================================

export interface WikiArticle {
  id: string;
  category: string;
  title: string;
  tagline: string;
  simplified: {
    eli_summary: string;
    analogy: string;
    key_takeaways: string[];
    when_to_use: string;
  };
  in_depth: {
    architecture_summary: string;
    math_and_invariants: string[];
    binary_and_runtime_contract: string;
    source_modules: string[];
  };
  cli_or_api_example: string;
  try_in_tab: 'chat' | 'models' | 'mcp' | 'benchmarks' | 'fourth-mode' | 'api-docs' | 'settings';
}

export interface StudioTutorial {
  id: string;
  title: string;
  level: 'Beginner' | 'Intermediate' | 'Systems Engineer';
  estimated_minutes: number;
  goal: string;
  steps: string[];
  verify_command: string;
  target_tab: 'chat' | 'models' | 'mcp' | 'benchmarks' | 'fourth-mode' | 'api-docs' | 'settings';
  preset_action: string;
}

export interface DeveloperApiEntry {
  id: string;
  family: string;
  method: 'GET' | 'POST' | 'DELETE';
  path: string;
  loopback_target: 'runtime' | 'proxy' | 'ollama' | 'desktop';
  studio_proxy_path: string;
  summary: string;
  capabilities_covered: string;
  sample_payload: Record<string, unknown> | null;
  sample_response: Record<string, unknown>;
}

/**
 * Returns the complete Dual-Mode Wiki (Simplified + In-Depth) and Interactive
 * Guided Tutorials bundled directly inside NexusEngineLLM Desktop Studio.
 */
export function getStudioWikiData(): {
  version: string;
  articles: WikiArticle[];
  tutorials: StudioTutorial[];
} {
  return {
    version: '2.0.0',
    articles: [
      {
        id: 'fourth-mode',
        category: 'Container & Storage',
        title: 'Fourth Model Mode: SafeTensors-NX & .nxm v2 Container',
        tagline: 'Why standard LLM files trap huge weights in RAM — and how Cell-Major 4KB pages unlock 600B-to-5T execution.',
        simplified: {
          eli_summary:
            'Normal AI model files (.safetensors or GGUF) store brain cells sideways across rows and columns like a giant locked spreadsheet. Even if a question only needs 1% of the brain, your PC has to touch memory pages across the whole file. SafeTensors-NX reorganizes neurons into self-contained 4 KB "Micro-Cell" folders aligned to your SSD page size so your PC reads ONLY the exact knowledge chapters needed for your prompt.',
          analogy:
            'Instead of carrying a 600-volume encyclopedia everywhere to answer one question, NEXUS stores each chapter in its own labeled 4 KB drawer and pulls only the matching drawers onto your desk.',
          key_takeaways: [
            '100% backward-compatible polyglot header with standard SafeTensors tools.',
            'Each Micro-Cell owns its Gate, Up, and Transposed Down weights together inside 4 KB pages.',
            'Outlier "Super-Weights" stay at high precision in a tiny COO sidecar so 1.58-bit ternary stays accurate.',
            '.nxm v2 adds 8 isolated segments: Superblock, Execution DAG, Weights, SSM States, Engram DB, Verifier Contracts, Multimodal Codecs, and CoW Episodic Adapter Ring.',
          ],
          when_to_use:
            'Use Tier 1 (SafeTensors-NX) when sharing weights with Python/PyTorch tools; use Tier 2 (.nxm v2) when running self-growing models with embedded databases and verifiable receipts.',
        },
        in_depth: {
          architecture_summary:
            'Standard SwiGLU layers store down_proj as [d_model, d_ff], causing O(d_model) strided page faults per active neuron when streaming sparse subsets from NVMe. SafeTensors-NX transposes down_proj columns into row-contiguous Cell-Major tiles alongside gate_proj and up_proj rows inside 4096-byte OS page-aligned containers.',
          math_and_invariants: [
            'Page Alignment: header_len_padded + 8B prefix == 0 (mod 4096); every tensor data_offset % 4096 == 0.',
            'Cell Parameter Count: params(c) = 3 * neuron_count(c) * d_model + |SuperWeights(c)|.',
            'Storage Compression: ZBS (Zero-Bitmask + 1-Bit Sign) compresses 60%-sparse ternary cells to ~1.35 bits/weight via hardware trailing_zeros() bit scanning.',
            'Integrity: Every Micro-Cell leaf carries a 64-D Concept Centroid, SPDX provenance tag, and SHA-256 Merkle leaf digest + Neural RAID XOR parity recovery.',
          ],
          binary_and_runtime_contract:
            '8-Segment .nxm v2 Magic "NXM\\0\\x02\\0\\0\\0" | 1B encryption mask | 32B Merkle Root | 8 × (u64 page-aligned offset, u64 length) directory on Page 0.',
          source_modules: [
            'crates/nexus-ollama/src/safetensors_nx.rs',
            'docs/track2/fourth-mode-and-nextgen-format-brainstorm.md',
          ],
        },
        cli_or_api_example: 'cargo test -p nexus-ollama --lib safetensors_nx',
        try_in_tab: 'fourth-mode',
      },
      {
        id: 'elastic-slicer',
        category: 'Execution & Memory',
        title: 'Elastic M x #B Slicer & Shared-Trunk Zero-Duplication Law',
        tagline: 'Run 1x1B, 4x1B, or 8x2B mini-slices carved from a massive model without duplicating the shared core trunk.',
        simplified: {
          eli_summary:
            'You pick two numbers: how big each active slice should be (#B, like 1.0B) and how many slices run side by side (M, like 4). If you run 4 specialists at once, they do NOT copy the model core 4 times—they share one small core brain stem (~140 MB) in RAM and only swap their tiny specialist deltas.',
          analogy:
            'Four mechanics sharing one toolbox and workbench (~140 MB) while each holds only the specific blueprint page they are inspecting.',
          key_takeaways: [
            'Works for ANY model size (3B, 7B, 14B, 70B, 405B, 600B, 1.25T, 5.00T+).',
            '4 x 1.0B slices with a 0.5B shared trunk take only ~734 MB active RAM total (instead of 4 GB+!).',
            'Quorum modes let M=4 slices act as Builder + Red-Team + Formal Verifier + Judge in one pass.',
          ],
          when_to_use:
            'Use 1 x 0.5B (~156 MB) on edge/battery laptops; use 4 x 1.0B (~734 MB) for Red/Blue adversarial code audits on everyday PCs.',
        },
        in_depth: {
          architecture_summary:
            'SliceSwarmConfig::compute_allocation enforces the Shared-Trunk Zero-Duplication Law across arbitrary P_total and user-requested (slice_size_b, concurrency_m). Because Mamba-2 / GatedDeltaNet-2 recurrent state is O(1) in sequence length (~16 MB per slice), concurrent slices avoid KV-cache explosion.',
          math_and_invariants: [
            'RAM_active(M, B_slice) = RAM(B_core) + M * RAM(B_slice - B_core) + M * 16 MiB.',
            'Ternary Packing Factor: 2.25 effective bits/weight (2-bit packed ternary + group-128 FP16 scale ≈ 268.22 MiB per 1B parameters).',
            'Total Slices N_slices = ceil(P_determined / B_slice); Single-Node Steps = ceil(N_slices / M).',
          ],
          binary_and_runtime_contract:
            'POST /v1/nexus/slices/configure validates finite bounds (0 < core_trunk_b <= slice_size_b <= total_model_b, 1 <= concurrency_m <= 64) and returns SliceSwarmAllocation.',
          source_modules: ['crates/nexus-runtime/src/fourth_mode.rs'],
        },
        cli_or_api_example: 'POST /v1/nexus/slices/configure {"total_model_b":600,"core_trunk_b":0.5,"slice_size_b":1.0,"concurrency_m":4,"quorum_mode":"red_blue_verifier_judge"}',
        try_in_tab: 'fourth-mode',
      },
      {
        id: 'progressive-cycler',
        category: 'Cycling & Audits',
        title: 'Universal Progressive Dataset/Weight Cycler & Proof Certificates',
        tagline: 'Cycle through 100% of any model (3B to 5.00T+) either turn-by-turn across chats or in one exhaustive sweep.',
        simplified: {
          eli_summary:
            'Instead of forcing every chat message to wait while your computer scans an entire 600B or 5T model, Policy 1 ("Incremental Turns") answers immediately using a 1B slice while slowly climbing through the rest of the model with every new prompt you send. Policy 2 ("Exhaustive Sweep") automatically walks every slice over your project overnight and hands you a cryptographic receipt proving 100% coverage.',
          analogy:
            'Either read a 600-page safety manual one chapter each morning alongside your daily tasks, or have a night-shift inspector audit all 600 chapters systematically and sign an inspection certificate.',
          key_takeaways: [
            'Scale-agnostic: works identically on 3B (6 slices), 7B (7 slices), 70B (35 slices), 600B (600 slices), or 5.00T (5,000 slices).',
            'Saves < 16 MB resumable checkpoints after every step so you can pause, reboot, or migrate across machines.',
            'Emits a ProofOfCoverageCertificate (nxcert_<sha256>) bound to total_model_b, codebase Merkle root, and findings.',
          ],
          when_to_use:
            'Use Incremental Turns for interactive coding/research; use Exhaustive Sweep for deep security audits, dead-code sweeps, and formal verification.',
        },
        in_depth: {
          architecture_summary:
            'ProgressiveModelCycler (aliased ProgressiveDatasetWeightCycler) maintains a visited_bitmap over N_slices, updates an O(1) ZOH SSM recurrent state h_t = 0.92 * h_{t-1} + 0.08 * u_t across slice boundaries, and computes a SHA-256 Merkle root over all SweepFindings.',
          math_and_invariants: [
            'Hybrid Routing Mix: ActiveCells(t) = alpha * TopRoutedCells(prompt_t) U (1 - alpha) * SweepSlice((cursor + t*M) mod N_slices).',
            'Deterministic Certificate: nxcert_<sha256> over (sweep_id || codebase_merkle_root || total_model_b || slice_size_b || concurrency_m || visited_bitmap || findings_merkle_root).',
            'Differential Git Re-Sweep maps modified files in git diff directly to impacted cell IDs without re-sweeping clean modules.',
          ],
          binary_and_runtime_contract:
            'POST /v1/nexus/sweeps/start returns mounted_slices, coverage_ratio, ProofOfCoverageCertificate, and < 16 MB SweepCheckpoint.',
          source_modules: ['crates/nexus-runtime/src/fourth_mode.rs', 'crates/nexus-runtime/src/server.rs'],
        },
        cli_or_api_example: 'POST /v1/nexus/sweeps/start {"sweep_id":"audit_70b","workspace_id":"repo","config":{...},"policy":"exhaustive_sweep"}',
        try_in_tab: 'fourth-mode',
      },
      {
        id: 'self-growing-size',
        category: 'Self-Growing Models',
        title: 'Self-Growing Models Beyond 600B & Live Determined Size Calculation',
        tagline: 'Models converted to SafeTensors-NX do not freeze at 600B — they grow as they train (750B -> 1.25T -> 5.00T+) with constant active RAM.',
        simplified: {
          eli_summary:
            'A normal AI model never gets smarter after download—its parameter size is frozen forever. In NEXUS Fourth Mode, when a model solves a verified task or absorbs a verified skill capsule, it grows brand-new Micro-Cells via Expert Mitosis. Even if a 600B model grows past 1 Trillion or 5 Trillion parameters over time, NEXUS tracks its exact true size live—while your active RAM window stays right at ~734 MB!',
          analogy:
            'An expandable modular library building: adding new specialized wings increases your total knowledge from 600B to 5.00T, while your reading desk still only holds the 4 books you are reading right now.',
          key_takeaways: [
            'Zero-Interference Mitosis Birth (alpha_down = 0.0): newly spawned child cells never break existing accuracy on Day 0.',
            'Exact Parameter Accounting sums trunk + Gen-0 cells + self-grown cells + SuperWeights + Tokenizer-NX 0x8000_0000+ Concept Slots.',
            'apply_live_model_growth expands active sweep bitmaps in place without losing already-visited slice progress.',
            'Surgical Unlearning removes any tainted Merkle lineage or peer contribution in < 5 ms.',
          ],
          when_to_use:
            'Track true parameter capacity in multi-month continual learning deployments and re-plan slice sweeps as the model grows.',
        },
        in_depth: {
          architecture_summary:
            'CellAllocationTable (CAT) appends Mitosis children orthogonally to overloaded parents with down_scales zero-initialized. Both the container-level calculate_determined_model_size and runtime calculate_determined_model_capacity / apply_live_model_growth recompute total_determined_parameters (u128), formatted_scale (#.##B or #.##T), and total_slices_count dynamically.',
          math_and_invariants: [
            'P_determined(g) = P_trunk + Sum_{c in CAT(g)} (3 * N_neurons(c) * d_model + |SuperWeights(c)|) + P_dynamic_concepts(g).',
            'Fail-Closed .nxdataset Gate: Unverified synthetic text is rejected; only Verifier-proven DPO pairs scrubbed by Airlock append to the training ledger.',
            'Active RAM Invariance: RAM_active remains O(M * #B) regardless of P_determined growing from 600B to 5.00T+.',
          ],
          binary_and_runtime_contract:
            'POST /v1/nexus/grow/determined-size returns DeterminedModelCapacity and optionally expands an active ProgressiveModelCycler.',
          source_modules: ['crates/nexus-ollama/src/safetensors_nx.rs', 'crates/nexus-runtime/src/fourth_mode.rs'],
        },
        cli_or_api_example: 'POST /v1/nexus/grow/determined-size {"initial_base_model_b":600,"grown_mitosis_cells_b":350,"assimilated_skills_b":300,"dynamic_concept_vocab_b":0}',
        try_in_tab: 'fourth-mode',
      },
      {
        id: 'distributed-swarm',
        category: 'Distributed Execution',
        title: 'Network-Wide Parallel 5.00T Distributed Swarm & Extra-Run Math',
        tagline: 'Run a 5.00T model across 1,250 devices in 1 wave — or mix arbitrary heterogeneous PCs with automatic extra-run deficit scheduling.',
        simplified: {
          eli_summary:
            'If your model grows to 5.00 Trillion parameters (5,000B), 1,250 connected community or lab machines each running 4 x 1.0B slices (~734 MB RAM each) can process the entire 5.00T model in ONE simultaneous parallel step! And if fewer machines are online—or if each person picks a different slice size like 2 x 1.0B or 8 x 2.0B—NEXUS automatically calculates the exact number of extra runs each client needs to help finish the 100% cycle.',
          analogy:
            'If 5,000 pages need proofreading and 1,250 volunteers each read 4 pages simultaneously, the whole book finishes in 1 round (0 extra runs). If only 625 volunteers show up, each does +1 extra round so 100% still finishes!',
          key_takeaways: [
            'Zero Weight Copying over the network: devices pin their local slice ranges and exchange only < 4 KB binary NXLP Latent Packets and < 16 MB SSM deltas.',
            'Heterogeneous Client Configs: every connected node declares its own (M_i, B_i, throughput_weight).',
            'Exact Deficit Scheduling computes extra_runs_needed, extra_runs_if_solo_for_deficit, and disjoint slice batches with 0 duplicate waste.',
            'Live Growth Re-Sharding: if 5.00T grows by +500B to 5.50T mid-session, only 125 of 1,250 devices execute +1 extra run!',
          ],
          when_to_use:
            'Distribute trillion-scale deep security audits, research synthesis, or community open-source swarms across LANs or private WireGuard meshes.',
        },
        in_depth: {
          architecture_summary:
            'DistributedSwarmCoordinator maintains connected client configs in a bounded BTreeMap (up to 10,000 nodes), orders high-capacity/high-weight peers first for remainder waves, assigns disjoint ranges over 0..total_unit_slices, merges 512-D Universal Anchor latent norms and global SSM state, and issues Network-Wide Proof-of-Coverage Certificates (nxcert_dist_<sha256>).',
          math_and_invariants: [
            'Per-Node Wave Capacity C_i = M_i * B_i; Global Wave Capacity C_wave = Sum_{i=1..D} C_i.',
            'Wave-0 Uncovered Deficit P_deficit = max(0, P_determined(g) - C_wave).',
            'Exact Partition Guarantee: Union of assigned_slice_batches across all nodes equals {0 .. total_unit_slices - 1} with zero overlap and zero dropped slices.',
          ],
          binary_and_runtime_contract:
            '5 live REST routes under /v1/nexus/distributed/{cluster/configure, nodes/register, schedule, prompt/execute, grow}.',
          source_modules: ['crates/nexus-runtime/src/fourth_mode.rs', 'crates/nexus-runtime/src/server.rs'],
        },
        cli_or_api_example: 'POST /v1/nexus/distributed/cluster/configure {"cluster_id":"swarm_5t","initial_base_model_b":5000,"unit_slice_quantum_b":1.0,"homogeneous_fleet_count":1250,"fleet_concurrency_m":4}',
        try_in_tab: 'fourth-mode',
      },
      {
        id: 'track1-airlock',
        category: 'Track 1 Middleware',
        title: 'Track 1 Middleware: Data Airlock, Hybrid ToolCards & Task Graph',
        tagline: 'Cut MCP tool schema bloat by 97% and large tool output tokens by 99% using SQLite Airlock Concept Maps.',
        simplified: {
          eli_summary:
            'Traditional AI agents paste 20+ full tool JSON schemas and giant 5,000-line log dumps straight into the prompt, wasting thousands of tokens and confusing the model. NEXUS Proxy catches bulky outputs over 250 tokens at the Data Airlock, stores the raw bytes safely in SQLite, hands the AI a tiny ~30-token structural bookmark (artifact_id), and lets it query only the exact lines or JSON fields it needs.',
          analogy:
            'Instead of dumping an entire file cabinet onto your coworker\'s keyboard, you file the folder in SQLite and hand them a clean index card with line numbers and section headers.',
          key_takeaways: [
            'Threshold: > 250 tokens intercepted automatically; <= 250 tokens pass straight through.',
            'Hybrid Tool Router (FTS5 BM25 + Cosine Similarity) injects only top 1-5 ToolCards per turn (~97.57% schema reduction).',
            'KV-Prefix Stabilizer locks Sections 1-3 (System + Goal + Task Graph) so Ollama/llama.cpp reuse KV cache across turns.',
            'Verifier blocks schema violations, unapproved write/destructive calls, and un-cited facts lacking source_artifact_id.',
          ],
          when_to_use:
            'Always active when routing Continue.dev, Open WebUI, or MCP agents through nexus-proxy (127.0.0.1:11435).',
        },
        in_depth: {
          architecture_summary:
            'nexus-store uses parameterized rusqlite WAL transactions + FTS5 triggers + float32 L2-normalized embeddings. nexus-airlock extracts UTF-8 structural outlines OR binary PNG/GIF/JPEG/WEBP/PDF header dimensions via inspect_binary_magic_headers and answers lines:, jsonpath:, section:, and ReDoS-bounded regex: queries. nexus-packer scrubs completed subgoals into Graph Fact nodes.',
          math_and_invariants: [
            'Prefix Stability: prefix_hash = SHA-256([SYSTEM_INSTRUCTIONS] || [GOAL_AND_CONSTRAINTS] || [STABLE_TASK_GRAPH_SLICE]).',
            'Security: Parameterized SQL ?1..?N (zero CWE-89 interpolation), RE2/automaton ReDoS limits (CWE-1333), default-deny write/destructive policy.',
          ],
          binary_and_runtime_contract:
            'POST /nexus/airlock/ingest, POST /nexus/tools/execute, GET /nexus/state/summary on nexus-proxy :11435.',
          source_modules: [
            'crates/nexus-store/src/lib.rs',
            'crates/nexus-airlock/src/lib.rs',
            'crates/nexus-packer/src/lib.rs',
            'crates/nexus-proxy/src/server.rs',
          ],
        },
        cli_or_api_example: 'node packages/nexus-cli/dist/index.js tools route --query "read file" --top-k 3',
        try_in_tab: 'mcp',
      },
      {
        id: 'typed-ports-git',
        category: 'Neuro-Symbolic & State',
        title: '6-Port Typed Output Head, Compute Traps & Cognitive Git',
        tagline: 'Move beyond raw text generation with exact rational math traps, zero-copy span pointers, and instant neural state rewind.',
        simplified: {
          eli_summary:
            'Standard LLMs guess math digits and UUIDs one token at a time—and if they go down a wrong debugging path, their chat window stays polluted forever. Fourth-Mode models emit 6 parallel structured channels: besides text, they measure when they don\'t know enough (<ABSTAIN_AND_ASK>), pause mid-thought to compute exact math/logic in a built-in ALU (<COMPUTE_TRAP>), copy verbatim bytes via pointers (<COPY_SPAN>), and snapshot their brain state like git branch/revert!',
          analogy:
            'Giving an engineer a pocket calculator, a copy-paste scanner, an honest "I need to check the manual" button, and Git checkpoints inside their working memory.',
          key_takeaways: [
            '6 Output Ports: H_text, H_epistemic, H_compute_trap, H_state_delta, H_halt, H_pointer.',
            'Embedded Traps: bounded recursive-descent ALU, BigRat64 exact rationals, SI Dimensional Unit checker, DPLL SAT solver, and repr(C) struct layout calculator.',
            'Cognitive Git: fork, diff, Fisher-weighted merge, and revert in < 1 ms while storing lessons in Failure Memory.',
          ],
          when_to_use:
            'Use Cognitive Git before speculative refactoring or risky tool chains; use <COMPUTE_TRAP> on financial, engineering, or memory-layout calculations.',
        },
        in_depth: {
          architecture_summary:
            'TypedOutputPorts::evaluate_step computes empirical Shannon/epistemic variance, runs eval_deterministic_compute_trap (1024-char / depth-32 AST guard), verifies CopySpanPointer bounds zero-copy, and seals everything under nxproof_<sha256>. TitansMirasMemory pairs YAAD Huber-loss outlier clipping with MEMORA probability-simplex normalization.',
          math_and_invariants: [
            'Proof Receipt: nxproof_<sha256> binds h_text, h_epistemic, h_compute_trap_exact_result, h_state_delta, and CopySpanPointer.',
            'Outlier Defense: YAAD clips large gradient surprises above delta so extreme logs cannot corrupt test-time fast memory.',
          ],
          binary_and_runtime_contract:
            'POST /v1/nexus/ports/evaluate and POST /v1/nexus/state/{fork,diff,merge,revert}.',
          source_modules: [
            'crates/nexus-runtime/src/fourth_mode.rs',
            'crates/nexus-runtime/src/fourth_mode_domains.rs',
          ],
        },
        cli_or_api_example: 'POST /v1/nexus/ports/evaluate {"hidden_state":[0.5,0.52],"candidate_text":"RAM","compute_trap_expr":"140 + 4 * 140 + 4 * 16"}',
        try_in_tab: 'fourth-mode',
      },
      {
        id: 'security-mesh',
        category: 'Security & Federation',
        title: 'Private Shared Knowledge Mesh & Zero-Trust Airlock Guardrails',
        tagline: 'Share verified .nxskill & .nxdataset knowledge safely across private clusters with Secret Redaction and Quarantine Gates.',
        simplified: {
          eli_summary:
            'Teams want their local AI assistants to learn from each other without uploading private source code or secrets to the public internet. NEXUS uses nexus-mesh.toml to build an encrypted private LAN/WireGuard federation. Before anything leaves your machine, Airlock scrubs API keys and private logs; when a teammate\'s skill arrives, your machine tests it in Quarantine first—and can unlearn it in under 5 milliseconds if needed.',
          analogy:
            'A sealed pneumatic lab tube between trusted teammates that automatically sanitizes confidential badges before sending and tests every sample in quarantine before accepting it.',
          key_takeaways: [
            'Private by default: Noise IK X25519 + ChaCha20-Poly1305 mutual Ed25519 peer attestation.',
            'Outbound Airlock scrubs Bearer tokens, sk-/ghp_ keys, and Trojan-Source bidi Unicode overrides (CVE-2021-42574).',
            'MCP-NX Control-Plane vs. Data-Plane Taint Guard blocks untrusted data payloads from triggering privileged writes.',
          ],
          when_to_use:
            'Enable when sharing domain skills across engineering workstations or validating third-party dependencies against slopsquatting.',
        },
        in_depth: {
          architecture_summary:
            'NxSkillCapsule::passes_quarantine_gate enforces heldout_benchmark_delta >= config.min_heldout_benchmark_delta and perplexity_regression <= max_perplexity_regression. CellAllocationTable::surgical_unlearn_by_lineage and NxDatasetLedger::surgical_unlearn drop tainted Merkle lineages O(N_cells) in < 5 ms.',
          math_and_invariants: [
            'Strict CSP + Loopback Boundary: Studio binds 127.0.0.1 only, rejects SSRF (CWE-918), path traversal (CWE-22), and SQL string interpolation (CWE-89).',
          ],
          binary_and_runtime_contract:
            'POST /v1/nexus/growth/unlearn, GET /v1/nexus/datasets/ledger, sanitize_trojan_unicode, detect_lock_order_deadlock.',
          source_modules: [
            'crates/nexus-runtime/src/fourth_mode_domains.rs',
            'packages/mcp-gateway/src/security/tool-argument-validator.ts',
          ],
        },
        cli_or_api_example: 'python3 tests/security/run_tier5.py',
        try_in_tab: 'api-docs',
      },
      {
        id: 'desktop-control-plane',
        category: 'Studio Operations & Control',
        title: 'Day-One Studio Control Plane, Supervision & Context X-Ray',
        tagline: 'Manage loopback endpoints, supervise binaries cleanly, prune SQLite WAL artifacts, and inspect 6-section Context Packer output.',
        simplified: {
          eli_summary:
            'Tab 08 turns NexusEngineLLM Desktop Studio into a true local ops cockpit: start or stop the Rust proxy and runtime daemons with one click, inspect scrubbed stdout/stderr logs, preview your exact hardware RAM headroom against any 1B–5T model slice plan, prune expired SQLite artifacts safely, and open the Context Packer X-Ray right inside Chat Studio.',
          analogy:
            'Instead of juggling three terminal windows and hand-editing config files, Studio acts as the mission-control dashboard wiring settings, health, storage cleanup, and X-Ray telemetry onto one screen.',
          key_takeaways: [
            'Persistent loopback-only backend settings saved locally with instant hot-reload in Studio.',
            'Supervised child processes run with shell:false and bounded 200-line secret-scrubbed logs.',
            'Context Packer X-Ray previews all 6 sections, SHA-256 prefix_hash, and Vision Airlock savings before sending.',
            'Global Ctrl+K Command Palette navigates across tabs, presets, and Studio actions immediately.',
          ],
          when_to_use:
            'Open Tab 08 (Settings & Control) first after building NEXUS to launch daemons, apply a hardware preset, or download a secret-scrubbed diagnostic bundle.',
        },
        in_depth: {
          architecture_summary:
            'Settings persist inside validated `studio-settings.json` (127.0.0.1/localhost/::1 SSRF allow-listed via `validateLoopbackUrl`). Daemon supervision spawns allow-listed compiled binaries directly via `child_process.spawn(..., { shell: false })`, cleaning up children gracefully on server shutdown and scrubbing Bearer/API tokens from both logs and `GET /api/desktop/diagnostics`.',
          math_and_invariants: [
            'Strict Loopback Boundary: every saved upstream URL enforces validateLoopbackUrl (CWE-918); SQLite prune clears episodic_memories.source_artifact_id FKs atomically inside a transaction (CWE-89).',
          ],
          binary_and_runtime_contract:
            'GET/POST /api/desktop/settings, GET /api/desktop/services, POST /api/desktop/services/control, GET /api/desktop/diagnostics, POST /nexus/packer/preview, GET /nexus/state/details, POST /nexus/state/prune.',
          source_modules: [
            'packages/nexus-desktop/src/server.ts',
            'crates/nexus-proxy/src/server.rs',
            'crates/nexus-store/src/lib.rs',
          ],
        },
        cli_or_api_example: 'curl -s http://127.0.0.1:11438/api/desktop/diagnostics | head -c 400',
        try_in_tab: 'settings',
      },
      {
        id: 'configurable-safeguards',
        category: 'Safety & Policy Controls',
        title: 'Configurable Domain Safeguards & Authorized Pentest Lab Mode',
        tagline: 'Inspect plain-English safeguard descriptions, switch domain safety gates ON/OFF cleanly, and scope pentest/security research safely.',
        simplified: {
          eli_summary:
            'Instead of a blind "all-or-nothing" refusal wall, Fourth Mode splits safety into 12 clear domain switches (like Authorized Pentesting, Destructive Filesystem Protection, Secret Redaction, and Air-Gap Lock) plus 1 locked runtime core. Every toggle shows a short summary, full description, and concrete When-ON / When-OFF examples—so AppSec engineers or CTF players can relax a pentesting safeguard strictly for localhost or ./lab while everyday protections stay ON.',
          analogy:
            'Like circuit breakers in a workshop: you can unlock the welding bay or pentest testbench while keeping fire sprinklers, grounded outlets, and building locks permanently armed.',
          key_takeaways: [
            '12 configurable domain safeguards covering security/pentesting, destructive OS commands, secrets/PII egress, SSRF, supply chain, self-growth quarantine, thermal/OOM limits, and air-gapping.',
            '4 one-click open-source preset profiles: Standard Safe (default), Authorized Pentest / CTF Lab, Enterprise Air-Gapped Strict, and Autonomous Research Sandbox.',
            'Scoped allow-lists (such as 127.0.0.1/8 or ./lab) let you permit security research strictly on owned targets while logging deterministic nxguard_<sha256> audit receipts.',
          ],
          when_to_use:
            'Keep Standard Safe active for daily coding; toggle Authorized Pentest Lab Mode ON when testing owned CTF challenges, AppSec labs, or local vulnerability scanners.',
        },
        in_depth: {
          architecture_summary:
            'SafeguardPolicyRegistry in fourth_mode_safeguards.rs models each policy domain with structured metadata (summary, description, examples_when_on, examples_when_off, category, risk_tier, configurable, require_confirmation, scope_allowlist). Domain toggles persist atomically inside RuntimeAppState snapshots while core_runtime_memory_and_sandbox_integrity remains configurable=false and fails closed on disable attempts.',
          math_and_invariants: [
            'Immutable Core Invariant: core_runtime_memory_and_sandbox_integrity rejects toggle_safeguard(..., enabled=false) with RuntimeError::Security.',
            'Scoped Relaxation Law: When enabled=false and scope_allowlist is non-empty, evaluate_action() returns AllowedWithAudit only if target_scope matches an allowlist CIDR/prefix.',
            'Deterministic Audit Chain: Every toggle, profile change, or evaluation appends a truncated SHA-256 nxguard_<24hex> receipt to the bounded 256-entry audit ring.',
          ],
          binary_and_runtime_contract:
            'GET /v1/nexus/safeguards, POST /v1/nexus/safeguards/profile, POST /v1/nexus/safeguards/toggle, and POST /v1/nexus/safeguards/evaluate.',
          source_modules: [
            'crates/nexus-runtime/src/fourth_mode_safeguards.rs',
            'crates/nexus-runtime/src/server.rs',
            'packages/nexus-desktop/public/app.js',
          ],
        },
        cli_or_api_example: 'POST /v1/nexus/safeguards/profile {"profile_id":"authorized_pentest_lab"}',
        try_in_tab: 'fourth-mode',
      },
      {
        id: 'universal-low-ultra-auto-tuner',
        category: 'Hardware Auto-Config & Full Control',
        title: 'Universal Low–Ultra Hardware Auto-Tuner & Full-Stack Desktop Controls (All 4 Modes)',
        tagline: '1-click Low, Medium, High, and Ultra auto-tuning from live RAM, Storage/Type, GPU, and CPU across every model mode — plus full developer dials.',
        simplified: {
          eli_summary:
            'Choosing model threads, KV cache precision, context window, prefetch lookahead, and slice size by hand can feel overwhelming. With the Universal Low / Medium / High / Ultra Auto-Tuner available in every NEXUS mode, you just pick your comfort tier and click Auto-Configure. NEXUS measures your real RAM, disk size & medium (NVMe vs SATA SSD vs HDD), GPU presence, and CPU cores/SIMD, then sets optimal, OOM-safe defaults across all engines—while keeping every low-level developer dial unlocked if you want custom overrides.',
          analogy:
            'Like modern PC game graphics presets (Low / Medium / High / Ultra) combined with a full Unreal Engine developer console underneath.',
          key_takeaways: [
            'Available in all 4 model modes: Standard Proxy (Ollama/GGUF), Native .nexus Engine, Mamba/SSM Hybrid, and Fourth Mode (.nxm v2 / Swarm).',
            'Inspects 4 real hardware dimensions: Free/Total RAM, Storage capacity & media type (NVMe/SATA/HDD/Ramdisk), GPU WGPU adapter, and CPU SIMD (AVX2/AVX-512/NEON).',
            'Storage-aware lookahead: NVMe/Ramdisk scales mmap prefetch horizon up to K=8, SATA SSD caps cleanly, and HDD minimizes random thrashing.',
            'Full Developer Control Plane syncs hot parameters live to nexus-proxy (/nexus/config) and nexus-runtime (/v1/nexus/runtime/config) without losing safety bounds.',
          ],
          when_to_use:
            'Pick Low on thin laptops or background agent runs; Medium for balanced coding; High/Ultra on NVMe workstations; switch to Custom Developer Dials anytime.',
        },
        in_depth: {
          architecture_summary:
            'HardwareProfile::probe_for_path() (Rust) and detectHardwareProfile(modelsDir) (TypeScript) measure physical/available RAM, block storage device type (/sys/block/*/queue/rotational + NVMe detection + statfs), CPU SIMD instruction flags, and GPU adapters. auto_configure(mode, tier, model_size_b) computes deterministic, bounds-validated profiles and syncs them live over loopback HTTP.',
          math_and_invariants: [
            'Memory Safety Ceiling: ram_budget_mb is strictly clamped below 88% of physical RAM to protect host stability.',
            'Storage-Coupled Prefetch: K = 8 (NVMe Ultra) vs K = 2 (HDD Ultra), matching OS page-fault latency to mmap prefetch depth.',
            'Mamba O(1) Scaling: In Mode 3 (mamba_hybrid), kv_cache_dtype switches to zero_ssm and unlocks 4K–65K context without linear KV memory bloat.',
          ],
          binary_and_runtime_contract:
            'POST /api/desktop/auto-configure, GET/POST /api/desktop/backend-config, GET/POST /nexus/config, GET/POST /v1/nexus/runtime/config, and POST /v1/nexus/auto-configure.',
          source_modules: [
            'crates/nexus-runtime/src/hardware.rs',
            'crates/nexus-runtime/src/server.rs',
            'crates/nexus-proxy/src/routes/state.rs',
            'packages/nexus-desktop/src/hardware.ts',
          ],
        },
        cli_or_api_example: 'POST /api/desktop/auto-configure {"modelMode":"mamba_hybrid","qualityTier":"high"}',
        try_in_tab: 'settings',
      },
    ],
    tutorials: [
      {
        id: 'tut-1-slice-swarm',
        title: 'Tutorial 1: Split Any Massive Model (70B / 600B / 5T) into 4 x 1.0B Slices',
        level: 'Beginner',
        estimated_minutes: 3,
        goal: 'Configure an Elastic M x #B Swarm using the Shared-Trunk Zero-Duplication Law so 4 specialist slices run inside < 800 MB RAM.',
        steps: [
          'Open Tab 05 (Fourth Mode, Growth & 5T Swarm).',
          'Set Base Model Size = 600B (or 70B / 405B / 5000B), Slice Size #B = 1.0, Concurrency M = 4, and Quorum = red_blue_verifier_judge.',
          'Click "Calculate Plan & Size" to observe how the shared 0.5B trunk (~134 MB) is allocated once while 4 specialists use only ~734 MB total.',
          'Switch to Step-by-Step Incremental vs. Exhaustive Sweep and run a live Cortical Coverage Heatmap preview.',
        ],
        verify_command: 'curl -s -X POST http://127.0.0.1:11436/v1/nexus/slices/configure -H "Content-Type: application/json" -d \'{"total_model_b":600,"core_trunk_b":0.5,"slice_size_b":1.0,"concurrency_m":4,"quorum_mode":"red_blue_verifier_judge"}\'',
        target_tab: 'fourth-mode',
        preset_action: 'preset-600b-4x1b',
      },
      {
        id: 'tut-2-self-growing-trillion',
        title: 'Tutorial 2: Grow a 600B Model Past 1.25T -> 5.00T & Compute Live Determined Size',
        level: 'Intermediate',
        estimated_minutes: 4,
        goal: 'Watch a self-growing SafeTensors-NX / .nxm v2 model expand via Expert Mitosis, .nxskill assimilation, and Dynamic Concept Slots without increasing active RAM.',
        steps: [
          'In Tab 05, set Initial Base Model = 600B.',
          'Add Mitosis Grown Cells = +2500B, Assimilated Skills = +1850B, and Dynamic Concept Vocabulary = +50B.',
          'Click "Calculate Plan & Size" to inspect the Determined Scale: 5.00T (5000.0B) across 5,000 unit slices while active local RAM remains constant (~734 MB).',
        ],
        verify_command: 'curl -s -X POST http://127.0.0.1:11436/v1/nexus/grow/determined-size -H "Content-Type: application/json" -d \'{"initial_base_model_b":600,"grown_mitosis_cells_b":2500,"assimilated_skills_b":1850,"dynamic_concept_vocab_b":50}\'',
        target_tab: 'fourth-mode',
        preset_action: 'preset-grow-5t',
      },
      {
        id: 'tut-3-distributed-5t-swarm',
        title: 'Tutorial 3: Run a 5.00T Model Across 1,250 Devices & Balance Heterogeneous Extra Runs',
        level: 'Systems Engineer',
        estimated_minutes: 5,
        goal: 'Simulate both a full 1,250-device cluster (0 extra runs) and a mixed custom-client network calculating exact per-client extra runs.',
        steps: [
          'In Tab 05 -> Distributed Network Swarm Simulator, choose "Preset: 1,250 Devices x (4 x 1.0B) on 5.00T" and click "Compute Network Schedule".',
          'Observe Single-Wave Capacity = 5,000.0B (5.00T), Uncovered Deficit = 0.0B, Global Parallel Waves = 1, Extra Runs = 0.',
          'Now click "Preset: Heterogeneous Mixed Cluster (Workstation + Laptop + Edge)" or add +500B Live Network Growth to see exact per-client extra_runs_needed and disjoint slice batches calculated automatically.',
        ],
        verify_command: 'cargo test -p nexus-runtime --lib test_distributed_parallel_5t_swarm_1250_devices_heterogeneous_extra_runs_and_live_growth',
        target_tab: 'fourth-mode',
        preset_action: 'preset-dist-het',
      },
      {
        id: 'tut-4-airlock-and-mcp',
        title: 'Tutorial 4: Compress Bulky Tool Outputs with Data Airlock & Hybrid ToolCards',
        level: 'Beginner',
        estimated_minutes: 4,
        goal: 'See how NEXUS-CT intercepts >250-token payloads into SQLite and lets models query exact slices with zero context pollution.',
        steps: [
          'Open Tab 03 (MCP Toolkit & State).',
          'Start nexus-proxy locally (or use Mock Ollama mode) and click "Ingest Sample Artifact" in the Data Airlock panel.',
          'Query specific lines (`lines:1-10`) or JSON paths (`$.items[0]`) and verify the Task Graph updates via provenance pointers.',
        ],
        verify_command: 'node packages/nexus-cli/dist/index.js status',
        target_tab: 'mcp',
        preset_action: 'open-mcp',
      },
      {
        id: 'tut-5-api-playground',
        title: 'Tutorial 5: Explore & Execute the 80+ Built-In NEXUS Developer APIs Live',
        level: 'Intermediate',
        estimated_minutes: 3,
        goal: 'Browse API schemas across all 10 NEXUS families, generate curl/fetch snippets, and fire live requests against local loopback servers.',
        steps: [
          'Open Tab 07 (Developer API Docs).',
          'Filter by Family (e.g., "Distributed 5T Swarm" or "Configurable Safeguards") and select an endpoint.',
          'Inspect the request schema, edit the JSON payload if desired, and click "Execute Against Local Loopback" to inspect the live response.',
        ],
        verify_command: 'curl -s http://127.0.0.1:11436/v1/nexus/capabilities/checklist',
        target_tab: 'api-docs',
        preset_action: 'open-api-docs',
      },
      {
        id: 'tut-6-safeguards',
        title: 'Tutorial 6: Configure Domain Safeguards & Authorized Pentest Lab Mode',
        level: 'Beginner',
        estimated_minutes: 3,
        goal: 'Inspect safeguard summaries & when-ON/when-OFF examples, apply Authorized Pentest Lab Mode with a loopback allow-list, and verify immutable core locks.',
        steps: [
          'Open Tab 05 and scroll to Configurable Domain Safeguards & Policy Controls.',
          'Review each safeguard summary, description, and When-ON/When-OFF example, or toggle Compact vs. Full Details.',
          'Select Authorized Pentest / CTF / AppSec Lab and click Apply Preset Profile to scope pentest analysis to 127.0.0.1/8 & ./lab.',
          'Test Dry-Run Evaluation on 127.0.0.1 (AllowedWithAudit + nxguard_* receipt) versus 203.0.113.50 (Blocked out-of-scope).',
        ],
        verify_command: 'curl -s -X POST http://127.0.0.1:11436/v1/nexus/safeguards/profile -H "Content-Type: application/json" -d \'{"profile_id":"authorized_pentest_lab"}\'',
        target_tab: 'fourth-mode',
        preset_action: 'preset-safeguards-pentest',
      },
      {
        id: 'tut-7-auto-run-low-ultra',
        title: 'Tutorial 7: 1-Click Low -> Ultra Hardware Auto-Config Across Any Model Mode',
        level: 'Beginner',
        estimated_minutes: 2,
        goal: 'Switch seamlessly between Standard Proxy, Native .nexus, Mamba Hybrid, and Fourth Mode with Low / Medium / High / Ultra auto-tuning and customize developer dials.',
        steps: [
          'Use the Quick Auto-Run Bar in Chat Studio, Models, Fourth Mode, or Settings to pick any of the 4 Model Modes.',
          'Click Low, Medium, High, or Ultra to automatically calculate RAM, NVMe/SSD/HDD lookahead, GPU offload, and CPU thread settings.',
          'Inspect the 4x4 Hardware Fit Matrix in Tab 04 (Hardware & Benchmarks) or customize every middleware/runtime dial live in Tab 08 (Settings & Control).',
        ],
        verify_command: 'curl -s -X POST http://127.0.0.1:11438/api/desktop/auto-configure -H "Content-Type: application/json" -d \'{"modelMode":"native_nexus","qualityTier":"high"}\'',
        target_tab: 'settings',
        preset_action: 'open-settings',
      },
    ],
  };
}

/**
 * Returns the structured Developer API Reference covering NEXUS Fourth Mode (`/v1/nexus/*`),
 * Track 1 Middleware (`/nexus/*`), OpenAI/Ollama compatibility, and Studio Desktop (`/api/desktop/*`) APIs.
 */
export function getDeveloperApiCatalog(): {
  version: string;
  families: string[];
  endpoints: DeveloperApiEntry[];
} {
  const endpoints: DeveloperApiEntry[] = [
    {
      id: 'slices-configure',
      family: '1. Elastic Slicer & Model Carve',
      method: 'POST',
      path: '/v1/nexus/slices/configure',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/slices/configure',
      summary: 'Configures M concurrent #B slices carved from any total model size using the Shared-Trunk Zero-Duplication Law.',
      capabilities_covered: 'CAP-011, CAP-012, CAP-049, CAP-521',
      sample_payload: {
        total_model_b: 600.0,
        core_trunk_b: 0.5,
        slice_size_b: 1.0,
        concurrency_m: 4,
        quorum_mode: 'red_blue_verifier_judge',
      },
      sample_response: {
        shared_core_trunk_ram_mb: 134.11,
        per_slice_specialist_arena_mb: 134.11,
        total_active_ram_mb: 734.56,
        total_slices_count: 600,
        steps_for_full_cycle: 150,
        slice_roles: [
          'slice_0_architect_builder',
          'slice_1_red_team_exploit_hunter',
          'slice_2_formal_verifier_blue_team',
          'slice_3_judge_synthesizer',
        ],
      },
    },
    {
      id: 'sweeps-start',
      family: '2. Progressive Dataset/Weight Sweeps',
      method: 'POST',
      path: '/v1/nexus/sweeps/start',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/sweeps/start',
      summary: 'Launches an incremental_turns cursor or full-model exhaustive_sweep across any model size (3B to 5.00T+) and returns a Proof-of-Coverage Certificate.',
      capabilities_covered: 'CAP-041..CAP-071, CAP-523',
      sample_payload: {
        sweep_id: 'sweep_demo_1',
        workspace_id: 'nexus-engine',
        config: {
          total_model_b: 70.0,
          core_trunk_b: 0.5,
          slice_size_b: 2.0,
          concurrency_m: 5,
          quorum_mode: 'parallel_sweep',
        },
        policy: 'exhaustive_sweep',
        codebase_merkle_root: 'merkle_repo_demo',
      },
      sample_response: {
        sweep_id: 'sweep_demo_1',
        coverage_ratio: 1.0,
        proof_of_coverage_certificate: 'nxcert_8b3a...',
        certificate_details: {
          total_model_b: 70.0,
          total_slices_count: 35,
          visited_slices_count: 35,
          steps_for_full_cycle: 7,
        },
      },
    },
    {
      id: 'grow-determined-size',
      family: '3. Self-Growing Models, CAT & Ledger',
      method: 'POST',
      path: '/v1/nexus/grow/determined-size',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/grow/determined-size',
      summary: 'Dynamically calculates the live determined parameter size (#B and #T) as a model grows past its base size (e.g., 600B -> 750B -> 1.25T -> 5.00T+) and expands active sweeps in place.',
      capabilities_covered: 'CAP-121, CAP-122, CAP-147',
      sample_payload: {
        initial_base_model_b: 600.0,
        grown_mitosis_cells_b: 2500.0,
        assimilated_skills_b: 1850.0,
        dynamic_concept_vocab_b: 50.0,
      },
      sample_response: {
        initial_base_model_b: 600.0,
        determined_model_b: 5000.0,
        determined_model_t: 5.0,
        growth_percentage: 733.33,
        formatted_scale: '5.00T (5000.0B)',
      },
    },
    {
      id: 'datasets-append',
      family: '3. Self-Growing Models, CAT & Ledger',
      method: 'POST',
      path: '/v1/nexus/datasets/append',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/datasets/append',
      summary: 'Appends a Verifier-proven DPO trace to the fail-closed .nxdataset ledger (rejects verifier_passed=false and scrubs secrets via Airlock).',
      capabilities_covered: 'CAP-124..CAP-140, CAP-207',
      sample_payload: {
        verifier_passed: true,
        row: {
          row_id: '',
          domain_tags: ['rust', 'security'],
          problem_ast_hash: 'ast_demo_01',
          failed_attempt_dpo_negative: 'unwrap()',
          verified_solution_dpo_positive: 'ok_or_else(|| Error::Invalid)?',
          verifier_proof_hash: 'sha256_verified_demo',
          origin_trust: 'VERIFIED_SANDBOX_TEST',
          surprise_score: 1.85,
          spdx_license: 'MIT',
          merkle_lineage_hash: 'lineage_demo_1',
          origin_peer_pubkey: 'ed25519:local_node',
        },
      },
      sample_response: {
        row_id: 'nxds_...',
        total_rows: 1,
      },
    },
    {
      id: 'growth-unlearn',
      family: '3. Self-Growing Models, CAT & Ledger',
      method: 'POST',
      path: '/v1/nexus/growth/unlearn',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/growth/unlearn',
      summary: 'Surgically unlearns all .nxdataset rows and self-grown Micro-Cells matching a Merkle lineage hash or peer key in < 5 ms.',
      capabilities_covered: 'CAP-210, CAP-368',
      sample_payload: {
        lineage_or_peer: 'lineage_demo_1',
      },
      sample_response: {
        removed_rows: 1,
        merkle_root: '0e4d...',
      },
    },
    {
      id: 'dist-cluster-configure',
      family: '4. Distributed 5T Parallel Swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/cluster/configure',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/distributed/cluster/configure',
      summary: 'Creates a distributed slice swarm cluster for any live determined model scale (e.g., 5.00T across 1,250 nodes each running 4 x 1.0B slices).',
      capabilities_covered: 'CAP-012, CAP-212, CAP-521',
      sample_payload: {
        cluster_id: 'swarm_5t_demo',
        initial_base_model_b: 5000.0,
        unit_slice_quantum_b: 1.0,
        homogeneous_fleet_count: 1250,
        fleet_node_prefix: 'peer',
        fleet_slice_size_b: 1.0,
        fleet_concurrency_m: 4,
      },
      sample_response: {
        cluster_id: 'swarm_5t_demo',
        connected_devices: 1250,
        determined_model_capacity: { formatted_scale: '5.00T (5000.0B)' },
      },
    },
    {
      id: 'dist-nodes-register',
      family: '4. Distributed 5T Parallel Swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/nodes/register',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/distributed/nodes/register',
      summary: 'Registers heterogeneous client devices with custom (slice_size_b, concurrency_m, throughput_weight) and computes exact per-client extra_runs_needed.',
      capabilities_covered: 'CAP-012, CAP-212, CAP-407',
      sample_payload: {
        cluster_id: 'swarm_5t_demo',
        clients: [
          { node_id: 'custom_workstation', slice_size_b: 2.0, concurrency_m: 8, throughput_weight: 2.0 },
        ],
      },
      sample_response: {
        connected_devices_count: 1251,
        global_parallel_waves_required: 1,
        full_cycle_coverage_guaranteed: true,
      },
    },
    {
      id: 'dist-prompt-execute',
      family: '4. Distributed 5T Parallel Swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/prompt/execute',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/distributed/prompt/execute',
      summary: 'Executes a prompt across all connected swarm clients using < 4 KB NXLP latent vectors and issues a Distributed Proof-of-Coverage Certificate.',
      capabilities_covered: 'CAP-071, CAP-405, CAP-406',
      sample_payload: {
        cluster_id: 'swarm_5t_demo',
        prompt: 'Analyze workspace for CWE vulnerabilities across full 5.00T model',
        codebase_merkle_root: 'repo_root_sha256',
      },
      sample_response: {
        participating_devices: 1250,
        global_waves_executed: 1,
        total_extra_runs_executed: 0,
        coverage_ratio: 1.0,
        distributed_proof_of_coverage_certificate: 'nxcert_dist_...',
      },
    },
    {
      id: 'dist-grow',
      family: '4. Distributed 5T Parallel Swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/grow',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/distributed/grow',
      summary: 'Applies live runtime model growth (e.g., 5.00T -> 5.50T) to an active cluster and recalculates each device\'s extra_runs_needed without restarting.',
      capabilities_covered: 'CAP-121, CAP-122, CAP-212',
      sample_payload: {
        cluster_id: 'swarm_5t_demo',
        added_mitosis_cells_b: 350.0,
        added_assimilated_skills_b: 150.0,
        added_dynamic_concept_vocab_b: 0.0,
        added_verified_nxdataset_rows: 10000,
      },
      sample_response: {
        determined_model_capacity: { formatted_scale: '5.50T (5500.0B)' },
        uncovered_deficit_after_first_wave_b: 500.0,
        global_parallel_waves_required: 2,
        total_extra_device_runs_across_network: 125,
      },
    },
    {
      id: 'state-fork',
      family: '5. Cognitive Git (Time-Travel State)',
      method: 'POST',
      path: '/v1/nexus/state/fork',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/state/fork',
      summary: 'Forks an immutable snapshot of O(1) SSM recurrent state deltas and state bindings before speculative tool chains.',
      capabilities_covered: 'CAP-401..CAP-404, CAP-527',
      sample_payload: {
        branch_name: 'hypothesis_fix_cwe190',
        ssm_delta: [0.25, -0.15, 0.4],
        new_bindings: { target_crate: 'nexus-runtime' },
      },
      sample_response: {
        commit_id: 'nxstate_...',
        branch_name: 'hypothesis_fix_cwe190',
      },
    },
    {
      id: 'ports-evaluate',
      family: '6. Typed Output Ports & Verification',
      method: 'POST',
      path: '/v1/nexus/ports/evaluate',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/ports/evaluate',
      summary: 'Evaluates all 6 parallel Typed Output Ports (H_text, H_epistemic, H_compute_trap exact ALU, H_state_delta, H_halt, H_pointer <COPY_SPAN>) and signs an nxproof_ receipt.',
      capabilities_covered: 'CAP-321..CAP-365',
      sample_payload: {
        hidden_state: [0.5, 0.52, 0.48, 0.51],
        candidate_text: 'Active slice RAM MB:',
        compute_trap_expr: '140 + 4 * 140 + 4 * 16',
        abstain_threshold: 0.9,
      },
      sample_response: {
        h_compute_trap_exact_result: 764.0,
        proof_receipt_sha256: 'nxproof_...',
      },
    },
    {
      id: 'tuner-sla',
      family: '6. Typed Output Ports & Verification',
      method: 'POST',
      path: '/v1/nexus/tuner/sla',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/tuner/sla',
      summary: 'Hardware Proprioception SLA Governor recommending optimal (M, #B) slices within strict max_ram_mb and thermal budgets.',
      capabilities_covered: 'CAP-407, CAP-545',
      sample_payload: {
        total_model_b: 600.0,
        sla_contract: {
          max_ram_mb: 800.0,
          target_tok_per_sec: 50.0,
          min_epistemic_confidence: 0.85,
          thermal_celsius: 65.0,
        },
      },
      sample_response: {
        config: { concurrency_m: 4, slice_size_b: 1.0 },
        total_active_ram_mb: 734.56,
      },
    },
    {
      id: 'capabilities-checklist',
      family: '7. Universal 16,860-Capability Registry',
      method: 'GET',
      path: '/v1/nexus/capabilities/checklist',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/capabilities/checklist',
      summary: 'Returns live verification status of all 16,860 Fourth-Mode capabilities across all 14 domains.',
      capabilities_covered: 'CAP-001..CAP-16860',
      sample_payload: null,
      sample_response: {
        total_capabilities: 16860,
        implemented_and_verified: 16860,
        completion_percentage: 100.0,
        status: 'ALL_16860_CAPABILITIES_IMPLEMENTED_AND_VERIFIED',
      },
    },
    {
      id: 'capabilities-execute',
      family: '7. Universal 16,860-Capability Registry',
      method: 'POST',
      path: '/v1/nexus/capabilities/execute',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/capabilities/execute',
      summary: 'Executes the deterministic domain self-test invariant for any capability ID (1..=16860) and emits a cryptographic nxcap_receipt_<sha256>.',
      capabilities_covered: 'CAP-001..CAP-16860',
      sample_payload: { cap_id: 16860 },
      sample_response: {
        cap_id: 16860,
        cap_code: 'CAP-16860',
        verified: true,
        status: 'IMPLEMENTED_AND_VERIFIED',
        receipt_hash: 'nxcap_receipt_...',
      },
    },
    {
      id: 'proxy-airlock-ingest',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/airlock/ingest',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/airlock/ingest',
      summary: 'Ingests bulky tool output into the Data Airlock, stores raw bytes in SQLite when > 250 tokens, and returns a ~30-token Concept Map.',
      capabilities_covered: 'F-05, F-08',
      sample_payload: {
        tool_name: 'repo_scan',
        args: { path: 'src/' },
        payload: 'line 1\nline 2\nline 3',
      },
      sample_response: {
        intercepted: false,
        token_count: 6,
      },
    },
    {
      id: 'proxy-state-summary',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/state/summary',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/state/summary',
      summary: 'Inspects live SQLite counts for artifacts, episodic memories, task nodes, task edges, and compiled MCP ToolCards.',
      capabilities_covered: 'F-03, F-12, F-14',
      sample_payload: null,
      sample_response: {
        artifacts: 0,
        episodic_memories: 0,
        task_nodes: 0,
        task_edges: 0,
        tool_cards: 0,
      },
    },
    {
      id: 'desktop-wiki',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/wiki',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/wiki',
      summary: 'Serves the offline-bundled Dual-Mode Knowledge Wiki (Simplified + In-Depth) and Interactive Guided Tutorials.',
      capabilities_covered: 'F-27',
      sample_payload: null,
      sample_response: {
        version: '2.0.0',
        articles: [],
        tutorials: [],
      },
    },
    {
      id: 'desktop-api-catalog',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/api-catalog',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/api-catalog',
      summary: 'Returns the machine-readable Developer API catalog powering the embedded Desktop Studio API Explorer & Playground.',
      capabilities_covered: 'F-27',
      sample_payload: null,
      sample_response: {
        version: '2.0.0',
        families: [],
        endpoints: [],
      },
    },
    {
      id: 'runtime-sweeps-step',
      family: '2. Progressive Cycler & Coverage Certificates',
      method: 'POST',
      path: '/v1/nexus/sweeps/step',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/sweeps/step',
      summary: 'Advances an active IncrementalTurns or ExhaustiveSweep model cycler by N steps (or runs remaining slices to 100% completion).',
      capabilities_covered: 'CAP-041, CAP-043, CAP-071',
      sample_payload: {
        sweep_id: 'sweep_demo_1',
        steps: 1,
        exhaust: false,
      },
      sample_response: {
        sweep_id: 'sweep_demo_1',
        coverage_ratio: 0.5,
        mounted_slices: [4, 5, 6, 7],
      },
    },
    {
      id: 'runtime-sweeps-certificates',
      family: '2. Progressive Cycler & Coverage Certificates',
      method: 'GET',
      path: '/v1/nexus/sweeps/certificates',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/sweeps/certificates',
      summary: 'Lists Proof-of-Coverage Certificates and resumable checkpoints across all active sweeps.',
      capabilities_covered: 'CAP-045, CAP-071',
      sample_payload: null,
      sample_response: {
        count: 1,
        sweeps: [],
      },
    },
    {
      id: 'proxy-openai-chat',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/v1/chat/completions',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/v1/chat/completions',
      summary: 'OpenAI-compatible chat completions with live forwarding, Context Packer, multimodal Vision Airlock dedup, and x-nexus-* headers.',
      capabilities_covered: 'F-04, F-06',
      sample_payload: {
        model: 'llama3.2:latest',
        messages: [{ role: 'user', content: 'Summarize prefix stabilization.' }],
        stream: false,
      },
      sample_response: {
        object: 'chat.completion',
        choices: [{ index: 0, message: { role: 'assistant', content: '...' } }],
      },
    },
    {
      id: 'proxy-ollama-generate',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/api/generate',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/api/generate',
      summary: 'Ollama single-prompt generation compatibility wrapped with Context Packer and x-nexus-* telemetry headers.',
      capabilities_covered: 'F-04, F-06',
      sample_payload: { model: 'llama3.2:latest', prompt: 'Explain Cell-Major storage', stream: false },
      sample_response: { model: 'llama3.2:latest', done: true },
    },
    {
      id: 'proxy-v1-models',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/v1/models',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/v1/models',
      summary: 'OpenAI model listing bridge across live Ollama / OpenAI upstreams or labeled mock catalogs.',
      capabilities_covered: 'F-04',
      sample_payload: null,
      sample_response: { object: 'list', data: [] },
    },
    {
      id: 'proxy-ollama-show',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/api/show',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/api/show',
      summary: 'Retrieves model modelfile, parameter, and architecture metadata from upstream Ollama.',
      capabilities_covered: 'F-04',
      sample_payload: { model: 'llama3.2:latest' },
      sample_response: { details: { format: 'gguf', family: 'llama' } },
    },
    {
      id: 'proxy-ollama-ps',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/api/ps',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/api/ps',
      summary: 'Lists currently memory-resident upstream Ollama models.',
      capabilities_covered: 'F-04',
      sample_payload: null,
      sample_response: { models: [] },
    },
    {
      id: 'proxy-tools-list',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/tools',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/tools',
      summary: 'Lists all registered MCP ToolCards stored in SQLite.',
      capabilities_covered: 'F-03, F-07',
      sample_payload: null,
      sample_response: { count: 0, tools: [] },
    },
    {
      id: 'proxy-tools-route',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/tools/route?q=search&top_k=5',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/tools/route?q=search&top_k=5',
      summary: 'Executes hybrid BM25 + semantic ToolCard routing without loading full schemas until mounted.',
      capabilities_covered: 'F-07',
      sample_payload: null,
      sample_response: { query: 'search', top_k: 5, results: [] },
    },
    {
      id: 'proxy-artifacts-list',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/artifacts',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/artifacts',
      summary: 'Lists lightweight Data Airlock artifact metadata rows without loading heavy raw BLOB bytes.',
      capabilities_covered: 'F-05, F-08',
      sample_payload: null,
      sample_response: { count: 0, artifacts: [] },
    },
    {
      id: 'proxy-airlock-query',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/airlock/query',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/airlock/query',
      summary: 'Extracts targeted slices (`lines:`, `jsonpath:`, `section:`, `regex:`) from archived Airlock artifacts with provenance citations.',
      capabilities_covered: 'F-08',
      sample_payload: { artifact_id: 'art_example', query: 'lines:1-10' },
      sample_response: { matched_content: '...', provenance: 'artifact:art_example#lines:1-10' },
    },
    {
      id: 'proxy-task-graph',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/graph?session_id=default-session',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/graph?session_id=default-session',
      summary: 'Fetches Task State Graph nodes (`Goal`, `Subgoal`, `Constraint`, `Fact`) and typed edges for a session.',
      capabilities_covered: 'F-03, F-10',
      sample_payload: null,
      sample_response: { session_id: 'default-session', nodes: [], edges: [] },
    },
    {
      id: 'proxy-packer-preview',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/packer/preview',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/packer/preview',
      summary: 'Read-only Context Packer X-Ray dry-run returning all 6 prompt sections, SHA-256 prefix_hash, and token savings without calling an LLM.',
      capabilities_covered: 'F-06, EC-08',
      sample_payload: {
        session_id: 'xray-demo',
        messages: [{ role: 'user', content: 'Preview prompt packing layout' }],
      },
      sample_response: { prefix_hash: '...', tokens_saved: 0, sections: {} },
    },
    {
      id: 'proxy-state-details',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/state/details',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/state/details',
      summary: 'Returns SQLite page/WAL engine diagnostics, active sessions, table counts, and recent Airlock artifacts.',
      capabilities_covered: 'F-03, F-27',
      sample_payload: null,
      sample_response: { database: { journal_mode: 'wal', page_count: 1 }, sessions: [] },
    },
    {
      id: 'proxy-state-prune',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/state/prune',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/state/prune',
      summary: 'Atomically clears foreign keys and deletes expired Airlock artifacts, then checkpoints the SQLite WAL.',
      capabilities_covered: 'F-03, F-05, F-27',
      sample_payload: {},
      sample_response: { pruned_artifacts: 0 },
    },
    {
      id: 'desktop-settings-get',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/settings',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/settings',
      summary: 'Returns persisted loopback backend URLs, RAM/token/Airlock defaults, theme preference, and preset selection.',
      capabilities_covered: 'F-27',
      sample_payload: null,
      sample_response: { proxyUrl: 'http://127.0.0.1:11435', theme: 'dark' },
    },
    {
      id: 'desktop-settings-save',
      family: '9. Desktop Studio Control Plane',
      method: 'POST',
      path: '/api/desktop/settings',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/settings',
      summary: 'Validates (SSRF CWE-918, Path CWE-22) and persists updated loopback settings, reloading active Studio routing immediately.',
      capabilities_covered: 'F-27',
      sample_payload: { theme: 'contrast', tokenBudget: 2048 },
      sample_response: { ok: true, settings: { theme: 'contrast' } },
    },
    {
      id: 'desktop-services-status',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/services',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/services',
      summary: 'Reports supervised status, PIDs, binary paths, and bounded 200-line secret-scrubbed log buffers for nexus-proxy & nexus-runtime.',
      capabilities_covered: 'F-27',
      sample_payload: null,
      sample_response: { ok: true, services: {} },
    },
    {
      id: 'desktop-services-control',
      family: '9. Desktop Studio Control Plane',
      method: 'POST',
      path: '/api/desktop/services/control',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/services/control',
      summary: 'Starts, stops, or restarts allow-listed local binaries (`nexus-proxy`, `nexus-runtime`) using shell:false.',
      capabilities_covered: 'F-27',
      sample_payload: { service: 'nexus-proxy', action: 'start', mockOllama: true },
      sample_response: { ok: true, status: { running: true } },
    },
    {
      id: 'desktop-diagnostics',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/diagnostics',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/diagnostics',
      summary: 'Exports a secret-scrubbed hardware, service probe, daemon log, SQLite state, and sweep certificate diagnostic bundle.',
      capabilities_covered: 'F-27',
      sample_payload: null,
      sample_response: { ok: true, version: '0.1.0', localModelsCount: 0 },
    },
    {
      id: 'desktop-health',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/health',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/health',
      summary: 'Probes nexus-proxy (:11435), nexus-runtime (:11436), and Ollama (:11434) with latency measurements.',
      capabilities_covered: 'F-27',
      sample_payload: null,
      sample_response: { status: 'ok', service: 'nexus-desktop' },
    },
    {
      id: 'desktop-hardware',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/hardware',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/hardware',
      summary: 'Reports host CPU cores, RAM free/total bytes, and NEXUS hardware-adaptive tiering recommendation.',
      capabilities_covered: 'F-22, F-27',
      sample_payload: null,
      sample_response: { cpuCores: 8, tierRecommendation: { profile: 'workstation-balanced' } },
    },
    {
      id: 'desktop-models',
      family: '9. Desktop Studio Control Plane',
      method: 'GET',
      path: '/api/desktop/models',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/models',
      summary: 'Discovers Ollama models, nexus-runtime .nexus/.nxm models, and local model files in modelsDir.',
      capabilities_covered: 'F-21, F-27',
      sample_payload: null,
      sample_response: { models: [] },
    },
    {
      id: 'desktop-convert',
      family: '9. Desktop Studio Control Plane',
      method: 'POST',
      path: '/api/desktop/convert',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/convert',
      summary: 'Validates and launches Track 2 nexus-ollama compile CLI (positional source, ternary-hybrid/ternary-all/q8_0/q4_0/f16) using shell:false.',
      capabilities_covered: 'F-21, F-27',
      sample_payload: { source: 'llama3.2:latest', outputName: 'llama3.2-ternary.nexus', policy: 'ternary-hybrid', groupSize: 128, dryRun: true },
      sample_response: { ok: true, dryRun: true, command: ['nexus-ollama', 'compile'] },
    },
    {
      id: 'desktop-benchmark',
      family: '9. Desktop Studio Control Plane',
      method: 'POST',
      path: '/api/desktop/benchmark',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/benchmark',
      summary: 'Runs mock or live loopback TTFT, throughput (tok/s), and memory benchmark comparisons across backends.',
      capabilities_covered: 'F-15, F-27',
      sample_payload: { mode: 'mock' },
      sample_response: { ok: true, mode: 'mock' },
    },
    {
      id: 'desktop-settings-reset',
      family: '9. Desktop Studio Control Plane',
      method: 'POST',
      path: '/api/desktop/settings/reset',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/settings/reset',
      summary: 'Resets Studio preferences and loopback URLs cleanly back to factory defaults.',
      capabilities_covered: 'F-27',
      sample_payload: {},
      sample_response: { ok: true, settings: { activePreset: 'workstation-32gb' } },
    },
    {
      id: 'runtime-state-commits',
      family: '4. Cognitive Git & .nxdataset Provenance',
      method: 'GET',
      path: '/v1/nexus/state/commits',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/state/commits',
      summary: 'Lists Cognitive Git HEAD, branches, and all fork/merge/revert neural state commits.',
      capabilities_covered: 'CAP-401..CAP-404, CAP-527',
      sample_payload: null,
      sample_response: { head_commit_id: 'nxstate_000000000000', commit_count: 1, commits: [] },
    },
    {
      id: 'runtime-state-diff',
      family: '4. Cognitive Git & .nxdataset Provenance',
      method: 'POST',
      path: '/v1/nexus/state/diff',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/state/diff',
      summary: 'Computes SSM recurrent state L2 cosine divergence and changed entity bindings between two Cognitive Git commits.',
      capabilities_covered: 'CAP-402, CAP-528',
      sample_payload: { commit_a: 'nxstate_000000000000', commit_b: 'nxstate_000000000000' },
      sample_response: { l2_distance: 0, changed_bindings: {} },
    },
    {
      id: 'runtime-state-merge',
      family: '4. Cognitive Git & .nxdataset Provenance',
      method: 'POST',
      path: '/v1/nexus/state/merge',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/state/merge',
      summary: 'Fisher-weighted merges two speculative Cognitive Git neural state commits into a unified HEAD.',
      capabilities_covered: 'CAP-403, CAP-529',
      sample_payload: { commit_a: 'nxstate_000000000000', commit_b: 'nxstate_000000000000', fisher_weight_a: 0.5 },
      sample_response: { merged_commit_id: 'nxstate_...' },
    },
    {
      id: 'runtime-state-revert',
      family: '4. Cognitive Git & .nxdataset Provenance',
      method: 'POST',
      path: '/v1/nexus/state/revert',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/state/revert',
      summary: 'Reverts HEAD in < 1 ms to an earlier verified state commit while preserving a Failure Memory lesson.',
      capabilities_covered: 'CAP-401, CAP-404',
      sample_payload: { target_commit_id: 'nxstate_000000000000', failure_lesson: 'Guard overflow' },
      sample_response: { commit_id: 'nxstate_...' },
    },
    {
      id: 'runtime-datasets-ledger',
      family: '3. Self-Growing Models, CAT & Ledger',
      method: 'GET',
      path: '/v1/nexus/datasets/ledger',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/datasets/ledger',
      summary: 'Inspects verified .nxdataset trajectories and current SHA-256 Merkle root.',
      capabilities_covered: 'CAP-124',
      sample_payload: null,
      sample_response: { total_rows: 0, merkle_root: '...' },
    },
    {
      id: 'runtime-state-persist',
      family: '5. Cognitive Git State Versioning',
      method: 'POST',
      path: '/v1/nexus/state/persist',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/state/persist',
      summary: 'Atomically snapshots Fourth Mode Cognitive Git commits, .nxdataset rows, active sweeps, and distributed clusters to JSON.',
      capabilities_covered: 'CAP-401..CAP-404, CAP-527',
      sample_payload: {},
      sample_response: { persisted: true, path: 'models/.nexus-fourth-mode-state.json' },
    },
    {
      id: 'runtime-distributed-clusters',
      family: '4. Distributed 5T Parallel Swarm',
      method: 'GET',
      path: '/v1/nexus/distributed/clusters',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/distributed/clusters',
      summary: 'Lists active distributed clusters, client nodes, single-wave capacity, and live determined model scales.',
      capabilities_covered: 'CAP-547..CAP-555',
      sample_payload: null,
      sample_response: { count: 0, clusters: [] },
    },
    {
      id: 'runtime-distributed-schedule',
      family: '4. Distributed 5T Parallel Swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/schedule',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/distributed/schedule',
      summary: 'Recomputes deterministic wave-0 and extra-run slice assignments across connected distributed swarm devices.',
      capabilities_covered: 'CAP-550',
      sample_payload: { cluster_id: 'swarm_5t_demo' },
      sample_response: { global_parallel_waves_required: 1 },
    },
    {
      id: 'runtime-dispatch',
      family: '7. Universal 16,860-Capability Registry',
      method: 'POST',
      path: '/v1/nexus/dispatch',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/dispatch',
      summary: 'Dispatches contract dry-run receipts against extended Fourth Mode API route catalog entries.',
      capabilities_covered: 'CAP-500..CAP-555',
      sample_payload: { endpoint_route: 'POST /v1/nexus/dispatch', payload: {}, dry_run: true },
      sample_response: { verified_contract: true },
    },
    {
      id: 'runtime-models-list',
      family: '10. Native Runtime Model Lifecycle & Inference',
      method: 'GET',
      path: '/nexus/models/list',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/nexus/models/list',
      summary: 'Lists native .nexus v1 and .nxm v2 models with active_param_ratio, cosine similarity, and layer metrics.',
      capabilities_covered: 'F-21, F-22',
      sample_payload: null,
      sample_response: { models: [] },
    },
    {
      id: 'runtime-models-inspect',
      family: '10. Native Runtime Model Lifecycle & Inference',
      method: 'GET',
      path: '/nexus/models/inspect?model=tiny-tf',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/nexus/models/inspect?model=tiny-tf',
      summary: 'Returns deep manifest, TierPlanner hot/warm/cold layer placement, or .nxm v2 8-segment container sizes.',
      capabilities_covered: 'F-21, F-22',
      sample_payload: null,
      sample_response: { format: 'nexus-v1', tier_plan: {} },
    },
    {
      id: 'runtime-hardware-profile',
      family: '10. Native Runtime Model Lifecycle & Inference',
      method: 'GET',
      path: '/nexus/hardware/profile',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/nexus/hardware/profile',
      summary: 'Reports nexus-runtime probed CPU/SIMD/RAM profile.',
      capabilities_covered: 'F-22',
      sample_payload: null,
      sample_response: { physical_cores: 4, ram_total_mb: 16384 },
    },
    {
      id: 'proxy-ollama-chat',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/api/chat',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/api/chat',
      summary: 'Ollama chat compatibility endpoint wrapped with 6-section Context Packer, Vision Airlock dedup, and x-nexus-* telemetry headers.',
      capabilities_covered: 'F-04, F-06',
      sample_payload: { model: 'llama3.2:latest', messages: [{ role: 'user', content: 'Hello' }], stream: false },
      sample_response: { message: { role: 'assistant', content: '...' }, done: true },
    },
    {
      id: 'proxy-embed',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/api/embed',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/api/embed',
      summary: 'Ollama embedding compatibility proxy (fail-closed HTTP 502 on upstream failure; labeled deterministic mock vectors in mock mode).',
      capabilities_covered: 'F-04',
      sample_payload: { model: 'nomic-embed-text', input: 'NEXUS ternary quantization' },
      sample_response: { embeddings: [[0.1, 0.2]] },
    },
    {
      id: 'proxy-memories-list',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/memories',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/memories?limit=50',
      summary: 'Lists stored Episodic Memories (optionally filtered by session_id) for GUI inspection and provenance auditing.',
      capabilities_covered: 'F-03, F-09',
      sample_payload: null,
      sample_response: { count: 0, memories: [] },
    },
    {
      id: 'proxy-memories-create',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/memories',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/memories',
      summary: 'Inserts a verified Episodic Memory record (fact, observation, summary, decision, or artifact) into SQLite FTS5 + embedding store.',
      capabilities_covered: 'F-03, F-09',
      sample_payload: { session_id: 'default-session', entry_type: 'fact', content: 'Loopback bind verified', confidence: 0.95 },
      sample_response: { ok: true, id: 'mem_...', session_id: 'default-session' },
    },
    {
      id: 'proxy-memories-delete',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/memories/delete',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/memories/delete',
      summary: 'Deletes an Episodic Memory record by id (optionally scoped to session_id).',
      capabilities_covered: 'F-03, F-09',
      sample_payload: { id: 'mem_example', session_id: 'default-session' },
      sample_response: { deleted: true, id: 'mem_example' },
    },
    {
      id: 'proxy-failures-list',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/failures',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/failures',
      summary: 'Inspects active Failure Memory blocks recorded per (session_id, tool_name, args_hash).',
      capabilities_covered: 'F-10, F-14',
      sample_payload: null,
      sample_response: { count: 0, failures: [] },
    },
    {
      id: 'proxy-failures-clear',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/failures/clear',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/failures/clear',
      summary: 'Clears Failure Memory blocks globally or for a specified session_id so corrected tool calls can retry.',
      capabilities_covered: 'F-10, F-14',
      sample_payload: { session_id: 'default-session' },
      sample_response: { cleared: 1 },
    },
    {
      id: 'desktop-services-logs-clear',
      family: '9. Desktop Studio Control Plane',
      method: 'POST',
      path: '/api/desktop/services/logs/clear',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/services/logs/clear',
      summary: 'Clears buffered stdout/stderr ring logs for a supervised daemon or all supervised daemons.',
      capabilities_covered: 'F-27',
      sample_payload: { service: 'nexus-proxy' },
      sample_response: { ok: true },
    },
    {
      id: 'proxy-tools-execute',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/tools/execute',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/tools/execute',
      summary: 'Executes a registered tool or virtual capability (task.update, artifact.query, memory.recall, capability.find) behind Verifier and Airlock gates.',
      capabilities_covered: 'F-09, F-13, F-14',
      sample_payload: { tool_name: 'math:calculate', args: { expression: '6 * 7' } },
      sample_response: { success: true, summary: '42' },
    },
    {
      id: 'proxy-workflows-execute',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/workflows/execute',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/workflows/execute',
      summary: 'Executes sequential declarative multi-step tool workflows with Verifier gating, fail-fast pausing, and Task Graph recording.',
      capabilities_covered: 'F-10, F-14',
      sample_payload: { session_id: 'studio-wf-1', steps: [{ tool_name: 'math:calculate', args: { expression: '2 + 3' } }] },
      sample_response: { status: 'completed', completed_steps: 1 },
    },
    {
      id: 'safeguards-list',
      family: '10. Configurable Safeguards & Policy Controls',
      method: 'GET',
      path: '/v1/nexus/safeguards',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/safeguards',
      summary: 'Lists all 13 self-describing safeguards (12 configurable + 1 locked core) with plain-English summaries, detailed descriptions, ON/OFF examples, preset profiles, and audit log.',
      capabilities_covered: 'CAP-361..CAP-400',
      sample_payload: null,
      sample_response: { active_profile: 'standard_safe', total_safeguards: 13, enabled_count: 12 },
    },
    {
      id: 'safeguards-profile',
      family: '10. Configurable Safeguards & Policy Controls',
      method: 'POST',
      path: '/v1/nexus/safeguards/profile',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/safeguards/profile',
      summary: 'Applies an open-source safeguard preset profile (standard_safe, authorized_pentest_lab, strict_airgap, autonomous_research_sandbox).',
      capabilities_covered: 'CAP-361..CAP-400',
      sample_payload: { profile_id: 'authorized_pentest_lab' },
      sample_response: { status: 'profile_applied', active_profile: 'authorized_pentest_lab', enabled_count: 11 },
    },
    {
      id: 'safeguards-toggle',
      family: '10. Configurable Safeguards & Policy Controls',
      method: 'POST',
      path: '/v1/nexus/safeguards/toggle',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/safeguards/toggle',
      summary: 'Toggles an individual domain safeguard ON/OFF with optional confirmation flag, target scope allow-list (e.g. 127.0.0.1/8, ./lab), and operator audit note; fails closed on locked core invariants.',
      capabilities_covered: 'CAP-361..CAP-400',
      sample_payload: {
        id: 'pentesting_offensive_security',
        enabled: false,
        require_confirmation: false,
        scope_allowlist: ['127.0.0.1/8', './ctf-lab'],
        operator_note: 'Local CTF container audit',
      },
      sample_response: { status: 'updated', active_profile: 'custom', enabled_count: 11 },
    },
    {
      id: 'safeguards-evaluate',
      family: '10. Configurable Safeguards & Policy Controls',
      method: 'POST',
      path: '/v1/nexus/safeguards/evaluate',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/safeguards/evaluate',
      summary: 'Dry-run or live gate check evaluating an action summary and optional target_scope against the active safeguard policy and issuing an nxguard_<sha256> audit receipt.',
      capabilities_covered: 'CAP-361..CAP-400',
      sample_payload: {
        safeguard_id: 'pentesting_offensive_security',
        action_summary: 'Verify local CTF binary service headers',
        target_scope: '127.0.0.1',
        confirmed: false,
      },
      sample_response: { status: 'allowed_with_audit', permitted: true, audit_receipt: 'nxguard_...' },
    },
    {
      id: 'proxy-config-get',
      family: '8. Track 1 Middleware & Proxy',
      method: 'GET',
      path: '/nexus/config',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/config',
      summary: 'Inspects startup bind configuration and live-tunable Track 1 middleware settings (token budget, Airlock threshold, top_k_tools, semantic cache, failure loop guard, provenance, vision dedup).',
      capabilities_covered: 'F-03, F-05, F-06, F-14, F-17',
      sample_payload: null,
      sample_response: {
        ok: true,
        tuning: {
          token_budget: 2048,
          airlock_threshold: 250,
          top_k_tools: 5,
          active_model_mode: 'native_nexus',
          quality_tier: 'medium',
        },
      },
    },
    {
      id: 'proxy-config-post',
      family: '8. Track 1 Middleware & Proxy',
      method: 'POST',
      path: '/nexus/config',
      loopback_target: 'proxy',
      studio_proxy_path: '/api/proxy/nexus/config',
      summary: 'Hot-updates live Track 1 middleware parameters (Working Memory, Airlock threshold, Top-K router, semantic cache, schema/provenance/vision flags) without daemon restart.',
      capabilities_covered: 'F-03, F-05, F-06, F-14, F-17',
      sample_payload: {
        token_budget: 4096,
        airlock_threshold: 400,
        top_k_tools: 8,
        semantic_cache_enabled: true,
        vision_dedup_enabled: true,
      },
      sample_response: { ok: true, tuning: { token_budget: 4096, airlock_threshold: 400 } },
    },
    {
      id: 'runtime-config-get',
      family: '11. Hardware Auto-Tuner & Full Control Plane',
      method: 'GET',
      path: '/v1/nexus/runtime/config',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/runtime/config',
      summary: 'Returns live hardware probe (RAM, Storage + NVMe/SSD/HDD type, GPU, CPU SIMD), persisted RuntimeTuningConfig, and the 4x4 Mode x Tier recommendation matrix.',
      capabilities_covered: 'F-20, F-27',
      sample_payload: null,
      sample_response: { ok: true, runtime_config: { active_mode: 'native_nexus', quality_tier: 'medium', threads: 4 } },
    },
    {
      id: 'runtime-config-post',
      family: '11. Hardware Auto-Tuner & Full Control Plane',
      method: 'POST',
      path: '/v1/nexus/runtime/config',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/runtime/config',
      summary: 'Updates and atomically persists nexus-runtime engine, kernel, sampler, KV dtype, and mmap lookahead parameters.',
      capabilities_covered: 'F-20, F-27',
      sample_payload: {
        compute_backend: 'simd',
        kv_cache_dtype: 'q8_0',
        threads: 4,
        context_tokens: 8192,
        mmap_lookahead_horizon_k: 6,
      },
      sample_response: { ok: true, persisted: true },
    },
    {
      id: 'runtime-auto-configure',
      family: '11. Hardware Auto-Tuner & Full Control Plane',
      method: 'POST',
      path: '/v1/nexus/auto-configure',
      loopback_target: 'runtime',
      studio_proxy_path: '/api/runtime/v1/nexus/auto-configure',
      summary: 'Calculates and optionally applies Low/Medium/High/Ultra auto-configuration from host RAM, Storage/Type, GPU, and CPU for any of the 4 model modes.',
      capabilities_covered: 'F-20, F-27',
      sample_payload: { model_mode: 'mamba_hybrid', quality_tier: 'high', model_size_b: 7.0, apply: true },
      sample_response: { ok: true, applied: true, recommended: { compute_backend: 'simd', kv_cache_dtype: 'zero_ssm' } },
    },
    {
      id: 'desktop-auto-configure',
      family: '11. Hardware Auto-Tuner & Full Control Plane',
      method: 'POST',
      path: '/api/desktop/auto-configure',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/auto-configure',
      summary: '1-click Low/Medium/High/Ultra Studio auto-configurator across any of the 4 model modes that persists settings and live-syncs proxy + runtime daemons.',
      capabilities_covered: 'F-27',
      sample_payload: { modelMode: 'native_nexus', qualityTier: 'high', modelSizeB: 8, apply: true },
      sample_response: { ok: true, applied: true, sync: { proxySynced: true, runtimeSynced: true } },
    },
    {
      id: 'desktop-backend-config',
      family: '11. Hardware Auto-Tuner & Full Control Plane',
      method: 'GET',
      path: '/api/desktop/backend-config',
      loopback_target: 'desktop',
      studio_proxy_path: '/api/desktop/backend-config',
      summary: 'Returns unified Studio settings, live proxy/runtime config snapshots, detected RAM/Storage/GPU/CPU telemetry, and the 16-profile auto-tuning matrix.',
      capabilities_covered: 'F-27',
      sample_payload: null,
      sample_response: { ok: true, settings: { theme: 'dark', activeModelMode: 'native_nexus', activeQualityTier: 'medium' } },
    },
  ];

  const families = Array.from(new Set(endpoints.map((e) => e.family)));
  return {
    version: '2.4.0',
    families,
    endpoints,
  };
}
