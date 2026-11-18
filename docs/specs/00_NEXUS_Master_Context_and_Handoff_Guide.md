# **NEXUS Engine: Master Context & AI Handoff Guide**

# **1\. Executive Summary & Core Vision**

NEXUS (Neural Execution & Unified Streaming) is a dual-track AI systems engineering project designed to eliminate the memory-bandwidth, context-overload, and Model Context Protocol (MCP) tool-bloat bottlenecks in modern Large Language Model (LLM) inference.

Instead of choosing between an immediate practical solution and deep foundational research, NEXUS operates on two parallel tracks:

* **Track 1: NEXUS-CT / NEXUS-MCP Middleware (Immediate Production Track)**  
  A local, model-agnostic runtime and proxy layer that sits in front of existing inference endpoints (starting with Ollama and `llama.cpp`) and MCP servers. It solves prompt tax, raw tool output dumps, and lost-in-the-middle context degradation today without requiring model retraining.  
* **Track 2: NEXUS Weight Compiler & Runtime (Deep R\&D Track)**  
  An experimental model converter and execution engine that ingests existing checkpoints (`.gguf`, `.safetensors`) into a Universal Intermediate Representation (IR), mapping dense matrices into a 3D Sparse Concept Graph with 1.58-bit Ternary states (-1, 0, \+1) and dynamic micro-routing (activating 2% to 5% of weights per token).

# **2\. First Principles: The Bottlenecks We Are Solving**

| Bottleneck | Mechanism & Impact | NEXUS Architectural Solution |
| :---- | :---- | :---- |
| **1\. Von Neumann Decode** | Single-user token generation is strictly memory-bandwidth limited, moving gigabytes of weight parameters from RAM to processor for every single generated token. | **Track 2 Weight Compiler**: Dynamic micro-routing over 1.58-bit ternary states, activating only 2–5% of the weight graph per token. |
| **2\. MCP Schema Bloat** | Exposing 20+ MCP tools stuff tens of thousands of JSON schema tokens into the active context window on every turn ("Prompt Tax"). | **Lazy Tool Routing**: Pre-compiled Tool Engrams indexed via vector/BM25 search; injects only 1–5 relevant schema cards on demand. |
| **3\. MCP Data Dump Overload** | Direct tool execution outputs (file dumps, DB queries, web scrapes) overflow active memory with unstructured text, driving latency spikes and context drift. | **Data Airlock**: Intercepts raw tool payloads, archives them externally as queryable artifacts, and returns concise summary maps to the KV cache. |
| **4\. Transcript Accumulation** | Unpruned conversational history and dead-end tool iterations pollute the KV cache, burning VRAM and degrading reasoning fidelity. | **Memory Scrubber**: Task State Graph tracking that cleans dead-end branches and replaces finished subgoals with single verified nodes. |

# **3\. Core Architectural Pillars**

* **Working Memory vs. Episodic Concept Store**  
  Working memory remains minimal (\~500 words of active subgoal state). Raw tool outputs and historical turns are stored losslessly in an external SQLite Episodic/Artifact Store, while only compact \~30-token "Concept Maps" and provenance pointers enter the LLM prompt.  
* **Pre-Compiled Tool Engrams & Lazy Routing**  
  MCP tool schemas are indexed once into compact Tool Cards and vector embeddings. A hybrid router (combining BM25, vector cosine similarity, and explicit capability tags) injects only the top 1–5 relevant tool cards per turn, or gracefully resolves `NEED_CAPABILITY` intents lazily.  
* **The Data Airlock**  
  Intercepts MCP tool responses before the model context receives them, stores the full payload as an indexed artifact, and hands the LLM a structured summary map coupled with virtual retrieval tools (`artifact.query`, `memory.recall`).  
* **Task State Graph & Memory Scrubber**  
  Tracks Goals, Subgoals, Constraints, Facts, Artifacts, and ToolCalls as a directed state graph. Once a subgoal completes, its noisy intermediate execution logs are scrubbed from Working Memory and compacted into a single verified summary node.

# **4\. Selected Multi-OS Technology Stack**

To guarantee maximum execution speed, zero-copy memory management, native cross-platform binaries (Windows, Linux, macOS), and full access to modern compiler and machine learning ecosystems:

* **Rust (Core Runtime, Proxy, Airlock, State Engine & IR Inspector)**  
  Powers the high-speed Ollama HTTP/SSE streaming proxy (`axum` \+ `tokio`), zero-copy GGUF/safetensors memory-mapped parser (`memmap2`), embedded vector/BM25 Tool Router, and SQLite Episodic/Task Graph engine (`rusqlite` / `sqlx`). Compiles to a single dependency-free native binary across Windows, macOS, and Linux.  
* **TypeScript / Node.js (MCP SDK Integration, CLI & IDE Bridge)**  
  Handles native Model Context Protocol server lifecycle management via `@modelcontextprotocol/sdk`, developer CLI workflows, and seamless integration with existing TypeScript IDE and peer-to-peer developer tooling.  
* **Python \+ C++/CUDA/WGPU (Track 2 Weight Compiler Lab)**  
  Python orchestrates calibration, Singular Value Decomposition (SVD), and 1.58-bit ternary (`-1, 0, +1`) distillation experiments against PyTorch and safetensors checkpoints, backed by custom Rust/C++/WebGPU kernels for cross-vendor hardware execution.

# **5\. Instructions for Future Gemini Task Threads (Handoff Protocol)**

When picking up this project in a new Gemini conversation or automated agent task thread, follow these steps in sequence:

1. Read `00_NEXUS_Master_Context_and_Handoff_Guide` (this document) to align on the core dual-track philosophy.  
2. Read `01_NEXUS_Architecture_and_Tech_Stack_Spec` for exact SQLite schemas, Rust/TypeScript module boundaries, API routes, and Track 2 IR specifications.  
3. Check `02_NEXUS_Roadmap_and_Task_Backlog` to identify the current active Phase and next uncompleted task item.  
4. Maintain strict separation between Track 1 (Ollama Middleware) and Track 2 (Weight Compiler) within the monorepo hierarchy to ensure deep R\&D experiments never block production middleware releases.

