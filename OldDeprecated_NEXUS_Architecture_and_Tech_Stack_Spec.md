# **NEXUS Engine: Technical Architecture & Multi-OS Tech Stack Specification**

> **Deprecated — kept verbatim for history (`UNX-DOC-12`).** This document is superseded by
> [`docs/specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md`](docs/specs/01_NEXUS_Architecture_and_Tech_Stack_Spec.md).
> Its table row "Track 2: Ternary Distillation & Calibration" is a mislabel that was corrected there:
> the weight compiler does SVD **analysis (report-only)** and **post-training** Absmean ternary
> quantization — there is no distillation, no calibration-data pipeline and no training loop in this
> repository. The row's library list is likewise historical: the shipped compiler is the
> stdlib/numpy-only `research/weight-compiler/` pipeline, not a `torch` training stack. Do not cite
> this file for current behaviour; the live spec and `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` are the sources.

# **1\. Why the Hybrid Rust \+ TypeScript \+ Python/WGPU Stack Wins**

To meet the requirements of extreme speed, minimal RAM footprint, full cross-OS portability (Windows, Linux, macOS), and low-level binary manipulation, NEXUS employs a tiered architecture leveraging each language where it exhibits maximum mechanical sympathy.

| Layer | Primary Language | Key Libraries / Crates | Why It Is Optimal |
| :---- | :---- | :---- | :---- |
| **Core Proxy, Context Packer & Airlock** | **Rust** | `tokio`, `axum`, `reqwest`, `serde_json` | Microsecond routing overhead, native async SSE streaming for Ollama `/api/chat` and `/v1/chat/completions`, tiny memory footprint, compiles to a single cross-OS binary. |
| **Episodic Store, Artifact DB & Task Graph** | **Rust \+ SQLite** | `rusqlite` (bundled), `sqlite-vec`, `Tantivy` / FTS5 | Embedded single-file database with zero external server setup on Windows/Linux/macOS; combines relational task graphs, FTS5 BM25 keyword search, and vector embeddings. |
| **MCP Host & Ecosystem Bridge** | **TypeScript (Node.js)** | `@modelcontextprotocol/sdk`, `zod` | Official first-class MCP protocol support, effortless spawning/pooling of community stdio and SSE MCP servers, and direct compatibility with existing Node/TS IDE projects. |
| **Track 2: Universal IR & Weight Parser** | **Rust** | `memmap2`, `gguf-rs`, `safetensors`, `wgpu` | Zero-copy `mmap` inspection of multi-gigabyte model files directly from NVMe/RAM without loading full weights into memory; portable GPU compute via WebGPU/Vulkan/DirectX12/Metal. |
| **Track 2: Ternary Distillation & Calibration** | **Python** | `torch`, `safetensors`, `numpy`, `scipy` | Direct access to SVD, activation profiling hooks, and quantization calibration pipelines before exporting compiled `.nexus` weight graphs to the Rust runtime. |

# **2\. Monorepo Directory Layout (`nexus-engine/`)**

The workspace is organized to isolate low-level proxying and hardware-adjacent crates from high-level protocol hosts and data science pipelines.

```
nexus-engine/
├── Cargo.toml                     # Rust Workspace root (Track 1 Core + Track 2 Runtime)
├── package.json                   # TypeScript Workspace root (MCP Bridge & CLI)
├── crates/
│   ├── nexus-proxy/               # Axum HTTP/SSE proxy intercepting Ollama endpoints (port 11435 -> 11434)
│   ├── nexus-packer/              # Token budgeter, KV-prefix stabilizer & Working Memory scrubber
│   ├── nexus-airlock/             # Tool output interceptor, chunker & 30-token Concept Map builder
│   ├── nexus-store/               # Embedded SQLite (FTS5 + Vector + Task Graph + Artifact blobs)
│   ├── nexus-ir/                  # Track 2: Zero-copy GGUF & safetensors parser & Universal IR builder
│   └── nexus-ternary-kernels/     # Track 2: Experimental 1.58-bit (-1, 0, +1) CPU/WGPU execution kernels
├── packages/
│   ├── mcp-gateway/               # TypeScript MCP client pool, Tool Card compiler & schema validator
│   └── nexus-cli/                 # Developer CLI for starting middleware, inspecting task graphs & running benchmarks
├── research/
│   └── weight-compiler/           # Python scripts for activation tracing, SVD & ternary weight distillation
└── docs/                          # Local mirror of Google Drive specification documents
```

# **3\. Core Database Schema (SQLite `nexus_state.db`)**

The unified state database handles structural metadata, long-term memory, working task trees, and cached tool schemas in a single transactional SQLite file.

## **3.1 Episodic & Artifact Store (`artifacts` & `episodic_memories`)**

### **`artifacts`**

Stores bulky intermediate raw output from execution steps to prevent prompt bloat while retaining verifiable data access.

* `id TEXT PRIMARY KEY` — Deterministic hash of payload or generated UUID.  
* `tool_name TEXT` — Identifier of the executing MCP or virtual tool.  
* `args_hash TEXT` — SHA-256 string of execution arguments for cache lookup.  
* `raw_payload BLOB` — Complete, uncompressed tool output binary/text.  
* `byte_size INTEGER` — Payload size in bytes.  
* `structure_map TEXT` — JSON outline mapping internal indices, lines, or keys.  
* `created_at INTEGER` — Unix epoch timestamp in milliseconds.  
* `ttl INTEGER` — Expiration epoch in milliseconds; null if persistent.

### **`episodic_memories`**

Dense semantic representations and structural context logs retrieved via hybrid search.

* `id TEXT PRIMARY KEY` — Memory entry unique identifier.  
* `session_id TEXT` — Logical session scoping identifier.  
* `entry_type TEXT` — Categorization tag: `fact`, `observation`, `summary`, or `decision`.  
* `content TEXT` — Cleaned text segment for prompt injection.  
* `source_artifact_id TEXT` — FK reference to raw data source in `artifacts`.  
* `confidence REAL` — Floating-point confidence score (\$0.0 \- 1.0\$).  
* `embedding BLOB` — Float32 byte array representing the vector embedding.  
* `created_at INTEGER` — Unix epoch timestamp in milliseconds.

## **3.2 Task State Graph (`task_nodes` & `task_edges`)**

### **`task_nodes`**

Tracks execution goals, active sub-tasks, dynamic constraints, and intermediate execution state.

* `id TEXT PRIMARY KEY` — Task node identifier.  
* `session_id TEXT` — Associated session identifier.  
* `node_type TEXT` — Operational type: `Goal`, `Subgoal`, `Constraint`, `Fact`, `Artifact`, `ToolCall`, `Observation`, `Decision`, or `Error`.  
* `status TEXT` — State enum: `active`, `completed`, `pruned`, or `failed`.  
* `summary TEXT` — Concise textual description of the node state.  
* `provenance_id TEXT` — FK reference tracking triggering memory or artifact.

### **`task_edges`**

Directed execution dependencies and dynamic relationships between tasks and constraints.

* `source_id TEXT` — Origin `task_nodes` identifier.  
* `target_id TEXT` — Destination `task_nodes` identifier.  
* `relation TEXT` — Relationship classification: `depends_on`, `derived_from`, `produced_by`, `contradicts`, `supports`, or `supersedes`.

## **3.3 Pre-Compiled Tool Engrams (`tool_cards`)**

### **`tool_cards`**

Minimal tool representation registry used by the central context router to inject schema context on demand.

* `id TEXT PRIMARY KEY` — Tool card identifier (`server_name:tool_name`).  
* `server_name TEXT` — Source MCP host identifier.  
* `tool_name TEXT` — Name of the executable function.  
* `capability_tags TEXT` — Comma-separated domain classification tags.  
* `one_line_purpose TEXT` — High-density, 15-word tool functionality description.  
* `compact_signature TEXT` — Minified function signature string.  
* `full_schema_json TEXT` — Complete JSON-Schema spec loaded only on demand.  
* `side_effect_level TEXT` — Safety classification: `readonly`, `write`, or `destructive`.  
* `embedding BLOB` — Vector embedding of tool descriptions for dynamic routing.

# **4\. Built-In NEXUS Virtual Tools**

To keep system prompt overhead low, standard MCP tool definitions are withheld from the default prompt context. Instead, NEXUS provides four core virtual meta-tools to the Ollama model:

1. `capability.find(description: string)`  
   Queries the local `tool_cards` semantic vector database to dynamically discover, fetch, and mount full JSON schemas for relevant external MCP tools into active context.  
2. `artifact.query(artifact_id: string, query: string)`  
   Executes structural extraction operations (such as line slicing, JSONPath queries, or regex filtering) on raw execution output buffered in `nexus-airlock` without loading full raw payloads into the model context window.  
3. `memory.recall(query: string, budget_tokens?: number)`  
   Searches the `episodic_memories` table using hybrid search (FTS5 BM25 \+ `sqlite-vec`), dynamic rank fusion, and token budgeting to retrieve previous context decisions and facts.  
4. `task.update(subgoal_id: string, status: string, distilled_summary: string)`  
   Updates node status in `task_nodes`, flushes expired intermediate tool logs from the context buffer via `nexus-packer`, and logs key progress outputs to stabilize KV-caches.

# **5\. Track 2: NEXUS Weight Compiler Specification**

Track 2 focuses on high-performance execution of quantized base models, optimizing memory layout and compute pathways directly on heterogeneous hardware.

## **5.1 Universal IR Header (`.nexus-ir`)**

The `.nexus-ir` specification acts as a zero-copy mapping layer over `.gguf` and `.safetensors` model files. It maps tensor locations directly to contiguous memory regions, bypassing full-model loading.

* **Layer & Tensor Indexing:** Exposes fixed-offset metadata maps detailing tensor names, parameter shapes, array strides, and byte offsets.  
* **Attention Topology:** Standardizes model attributes across parameter families into unified execution fields, explicitly modeling key-value head counts (\$H\_{kv}\$) and dimension strides (\$d\_{head}\$).  
* **Sparsity Masks:** Embeds pre-computed activation sparsity bitmasks directly into layer headers to allow skipping deactivated feed-forward blocks during compute sweeps.

## **5.2 Ternary Weight Quantization (`-1, 0, +1`)**

NEXUS converts standard floating-point model weights into low-bit representation graphs tailored for commodity hardware.

* **Absmean Quantization:** Quantizes linear transformation matrices to ternary states (\$W \\in {-1, 0, \+1}\$) using symmetric scaling factors:

\$\$\\alpha \= \\frac{1}{N} \\sum\_{i,j} \|W\_{ij}\|, \\quad \\tilde{W} \= \\text{Clip}\\left(\\text{Round}\\left(\\frac{W}{\\alpha}\\right), \-1, \+1\\right)\$\$

* **Bit Packing & Zero-Point Skipping:** Packs ternary values into 2-bit physical storage formats (4 values per byte). Kernel execution loops drop zero-value multiplications, executing weight matrices entirely via low-power bitwise masking and integer accumulation steps.

## **5.3 3D Concept Router**

A runtime execution optimizer designed to reduce memory transfer overhead by predicting required weight blocks.

* **Activation Profiling:** Pre-calculates activation probability vectors across targeted operational domains (Coding, Mathematics, Tool Routing, Summarization).  
* **Lookahead Prefetcher:** A lightweight CPU execution hook evaluates early-layer hidden states (\$L\_0 \- L\_3\$) against activation signatures, calculating dynamic route probability vectors.  
* **Dynamic Loading:** Prefetches and streams only active matrix sub-blocks into GPU/VRAM cache buffers for downstream layers, lowering total active memory pressure during processing runs.

