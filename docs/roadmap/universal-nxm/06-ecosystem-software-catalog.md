# 06. Reference catalog of popular AI software

**Status:** reference snapshot (docs only), taken 2026-11-23. It describes other people's software as found on that day. It will go stale; section 9 says how to refresh it.

Back to the [plan overview](README.md). Evidence labels **[R]**, **[L]**, **[K]**, **[P]** are explained there.

This page is the plain-text record the owner asked for: what the tools people actually use can do, which model formats they take, and how they expose it. Page 07 turns it into requirements for NEXUS.

**How much to trust each entry.** Entries marked **[L]** were read from the project's own README, documentation or release notes on 2026-11-23. Several of those pages were long and could only be read in part; where that happened the entry says "partly read", and the items from the unread part are marked "summary". Entries marked **[K]** were written from general knowledge and were not re-checked. A feature that is not listed for a tool means "not stated in what was read", not "the tool cannot do it".

---

## 1. At a glance

| Tool | Kind | Text | Vision in | Image out | Video out | Speech in | Speech out | Main model formats | Evidence |
|---|---|---|---|---|---|---|---|---|---|
| Ollama | Model runner with store and API | yes | yes **[K]** | experimental, macOS first | | | | GGUF, safetensors import | **[L]** partly, **[K]** |
| LM Studio | Desktop app and headless daemon | yes | yes **[K]** | none seen | none seen | none seen | none seen | GGUF, MLX | **[L]** |
| Jan | Desktop app | yes | | none | | none | none | GGUF, MLX | **[L]** |
| llama.cpp | Engine, server, multimodal library | yes | yes | no | no | audio input to language models | no | GGUF | **[L]** partly |
| KoboldCpp | Single-file all-in-one runner | yes | yes | yes | yes | yes | yes | GGUF; formats for image and speech models not checked | **[L]** partly |
| LocalAI | Multi-backend API server | yes | yes | yes | yes | yes | yes | Whatever its backends take | **[L]** partly |
| GPT4All | Desktop app | yes | | | | | | GGUF | **[K]** |
| text-generation-webui (re-read as TextGen in section 2.8) | Web UI with several loaders | yes | | | | | | GGUF, safetensors, EXL2 and EXL3 | **[K]** |
| vLLM | High-throughput server | yes | yes **[K]** | | | | | safetensors repositories | **[K]**, advisories **[L]** |
| AnythingLLM | Workspace, retrieval and agents | through providers | yes | | | yes | yes | None of its own; connects to runners | **[L]** |
| Open WebUI | Multi-user web front end | through backends | | through providers | through providers | yes | yes | None of its own | **[L]** |
| ComfyUI | Node-graph engine for generative media | yes, as nodes | yes, as nodes | yes | yes | | music and sound, not speech | Checkpoints and separate parts; exact file formats not checked | **[L]** |
| AUTOMATIC1111 web UI | Image generation web UI | | | yes | | | | `.ckpt`, safetensors | **[L]** partly |
| Forge | Platform on top of the above | | | yes | | | | safetensors, GGUF for some models | **[L]** |
| Forge Neo | Continuation of Forge | | | yes | yes | | | safetensors, mixed-precision files | **[L]** |
| InvokeAI | Image studio with canvas and nodes | used for prompt help | used for prompt help | yes | through external APIs | | | `.ckpt`, Diffusers folders, some GGUF | **[L]** partly |
| stable-diffusion.cpp | C and C++ engine for image and video | | | yes | yes | | | `.ckpt`, `.pth`, `.pt`, safetensors, GGUF | **[L]** |
| whisper.cpp, faster-whisper | Speech recognition engines | | | | | yes | | Legacy GGML files, CTranslate2 folders | **[K]** |
| Piper, Kokoro and similar | Speech synthesis engines | | | | | | yes | ONNX with a JSON description | **[K]** |

Blank cells mean "not stated in what was read". The format column mixes what the sources stated with general knowledge; the fact sheets below say which is which.

---

## 2. Language-model runners and desktop apps

### 2.1 Ollama

- **What it is:** a local model runner with its own model store, a command line, a local HTTP API and a public model library. **[K]**
- **Evidence:** import page and Modelfile page read on 2026-11-23 **[L]**; the image-generation item comes from a news report, not from Ollama's own pages; the rest is **[K]**.
- **Release seen:** a `v0.34.0` tag exists **[L]**.
- **Model intake [L]:** imports a GGUF model or a safetensors model folder. It does not quantise a GGUF during import. Split GGUF files are imported with a wildcard in `FROM`. For safetensors, the Modelfile page lists Llama (2, 3, 3.1, 3.2), Mistral (1, 2, Mixtral), Gemma (1, 2) and Phi3 as supported architectures, and Llama (2, 3, 3.1), Mistral (1, 2, Mixtral) and Gemma (1, 2) for safetensors adapters. GGUF adapters are accepted.
- **Modelfile [L]:** instructions `FROM`, `PARAMETER`, `TEMPLATE`, `SYSTEM`, `ADAPTER`, `LICENSE`, `MESSAGE`, `REQUIRES`. Parameters: `num_ctx`, `repeat_last_n`, `repeat_penalty`, `temperature`, `seed`, `stop`, `num_predict`, `draft_num_predict`, `top_k`, `top_p`, `min_p`.
- **Store [R]:** content-addressed blobs plus manifests whose layers are typed by media type: model, projector, template, system, params, licence. This repository already reads that layout.
- **Image generation:** announced on 2026-01-20 as experimental, on macOS first, with two image model families and image editing planned, Windows and Linux to follow (news report dated 2026-01-23). Not confirmed from Ollama's own documentation.
- **API [K]:** native routes for generate, chat, embed, list, show (with a capability list per model), pull, create and running models; OpenAI-compatible chat. NEXUS's proxy already speaks the Ollama dialect **[R]**.
- **Capabilities reported per model [K]:** completion, tools, insert, vision, embedding, thinking.
- **Security notes [L]:** 31 advisories are recorded for the Go module in the OSV database. They include a path traversal through model digests (CVE-2024-37032, with a very high exploit-prediction score, page 08), a traversal while extracting archives (CVE-2024-45436), missing authentication on model management (CVE-2025-63389), an out-of-bounds read in the GGUF loader (CVE-2026-7482) and another digest path traversal (CVE-2026-7020).
- **Worth noting for NEXUS:** the store layout, the typed layers and the per-model capability list are the closest existing thing to this plan's components and Tag Record. The advisories show exactly where a model store gets attacked: digests used as paths, archive extraction, an unauthenticated management API, and the GGUF parser.

### 2.2 LM Studio

- **What it is:** a desktop application for running local language models, with a headless daemon and developer tooling. Proprietary **[K]**.
- **Evidence [L]:** the 0.4.0 release post, the application documentation and the changelog.
- **Releases seen [L]:** 0.4.0 on 2026-01-28; newest 0.4.28 on 2026-10-31. A separate application named Bionic exists, version 1.2.2 on 2026-11-20.
- **Runs on [L]:** macOS, Windows, Linux.
- **Engines and formats [L]:** GGUF through llama.cpp; MLX on Apple Silicon. Release 0.4.25 added an engine named Splash for newer Apple Silicon machines.
- **What it can do [L]:**
  - Search and download models from Hugging Face.
  - Chat with documents (retrieval).
  - Model Context Protocol servers, including through the API.
  - Headless daemon ("llmster") separate from the window.
  - Parallel requests with continuous batching, a setting for maximum concurrent predictions, a unified key-value cache (0.4.0, with llama.cpp engine 2.0.0).
  - Chat export, split view, a developer mode.
  - Draft-model accelerators of several kinds (0.4.22).
- **API [L]:** OpenAI-like endpoints; a stateful chat endpoint with response ids that chain turns; an Anthropic-compatible messages endpoint (0.4.22); permission keys; images returned by tools; further endpoints added in 0.4.26. Software development kits for Python and JavaScript, and a command-line tool.
- **Not seen [L]:** image generation, speech recognition or speech synthesis in the eight newest releases.
- **Worth noting for NEXUS:** the separation of daemon and window, permission keys for the local API, stateful responses, and two engines behind one model list.

### 2.3 Jan

- **What it is:** an open-source desktop application described as an alternative to ChatGPT that runs fully offline. Built on Tauri and llama.cpp. Apache 2.0 licence. **[L]**
- **Evidence [L]:** repository page, model-management documentation, the 0.8.5 release notes.
- **Releases seen [L]:** 0.8.0 on 2026-05-22 (multi-token prediction, llama.cpp router mode, inline approval of tool calls); 0.8.4 (native web search); 0.8.5 on 2026-10-08 (fixes).
- **Engines and formats [L]:** GGUF through llama.cpp, bundled in the installer with CUDA 13, Vulkan and Metal builds; an MLX engine for Apple Silicon. No local models on Intel Macs.
- **What it can do [L]:** local models from Hugging Face; cloud providers (OpenAI, Anthropic, Mistral, Groq, MiniMax, Google, OpenRouter); custom assistants; Model Context Protocol; a first-run wizard.
- **Model handling [L]:** "Fits", "May be slow", "Won't fit" labels per model; quantisation choices named Small, Balanced, Large; a "Recommended" tag.
- **API [L]:** OpenAI-compatible server on `localhost:1337`. When bound to all interfaces it enforces a trusted-hosts list. The 0.8.5 release notes tie that fix to a GitHub security advisory; its id is left out here because the OSV database returned no record for it on 2026-11-23.
- **Not present [L]:** image generation, speech recognition, speech synthesis.
- **Worth noting for NEXUS:** the fit labels and plain-word quantisation choices are the best consumer wording seen; the trusted-hosts rule is a real fix for a real exposure; it is the only reviewed desktop app on the same shell technology the NEXUS redesign prefers.

### 2.4 llama.cpp

- **What it is:** the C and C++ inference engine behind most GGUF tools, with a server and a multimodal library. MIT licence **[K]**.
- **Evidence [L]:** multimodal documentation and the multimodal tool README read in full; the server README partly read.
- **Multimodal [L]:** provided by a library named `libmtmd`, which replaced the older LLaVA code. "Currently, we support image, audio and video input." It uses two GGUF files, the model and a projector, selected with `-hf`, or `-m` plus `--mmproj`; there are switches to disable the projector or keep it off the GPU. The README warns it is under very heavy development and that breaking changes are expected.
  - Vision models listed: Gemma 3 (4b, 12b, 27b), the SmolVLM family, Pixtral 12B, Qwen2-VL, Qwen2.5-VL, Mistral Small 3.1 24B, InternVL 2.5 and 3, Llama 4 Scout, Moondream2, Gemma 4 (E2B, E4B, 26B-A4B, 31B).
  - Audio models listed: Ultravox 0.5, Voxtral Mini 3B, Qwen3-ASR.
  - Mixed: Qwen2.5-Omni, Qwen3-Omni 30B-A3B, Gemma 4 E2B and E4B.
  - Speech output is documented in the server README, not on the multimodal page (see below).
- **Server features [L]**, the list at the top of its README: inference of F16 and quantised models on GPU and CPU; OpenAI-compatible chat completions, responses and embeddings routes; an Anthropic Messages compatible route; a reranking endpoint; parallel decoding with multi-user support; continuous batching; multimodal; monitoring endpoints; schema-constrained JSON output; assistant prefill; function calling and tool use; speculative decoding; a web interface.
- **Server features, summary only:** a router mode that serves several models with a folder, presets and a maximum number loaded; API keys; TLS; Model Context Protocol servers over standard input and output; applying adapters without reload; health, properties, model and tool listing routes.
- **Speech in the server **[L]**** (server README, main branch, re-read 2026-11-24, review F-G22): `POST /tts` generates speech from text for models that can generate audio; `POST /v1/audio/speech` is an OpenAI-compatible wrapper over it (WAV or raw PCM only, the model's own sample rate, OpenAI voice names not mapped); a WebSocket `/v1/realtime` route transcribes streamed audio for models with a streaming audio encoder and can also hold a realtime conversation.
- **Not present **[L]**:** image generation in the server.
- **Security notes [L]:** a buffer overflow from a malicious GGUF (CVE-2025-49847), a heap overflow in the tokenizer through a signed and unsigned mix-up (CVE-2025-52566), and a write-what-where in the remote procedure server (CVE-2024-42479). The Python binding had a template injection through chat templates stored in model metadata (CVE-2024-34359).
- **Worth noting for NEXUS:** the model-plus-projector pair is the pattern the composite must describe; the server already speaks three API dialects; the parser and template advisories are the textbook cases behind the rules on page 08.

### 2.5 KoboldCpp

- **What it is:** "Run GGUF AI models locally with a KoboldAI UI. One File. Zero Install." AGPL 3.0 licence. **[L]**
- **Evidence [L]:** README, partly read.
- **Runs on [L]:** Windows, Linux, macOS on Apple Silicon, Android through Termux, Docker, hosted notebooks. CUDA and Vulkan acceleration.
- **What it can do [L]:**
  - Text generation from GGUF; vision input. Older GGML files are still loaded (summary).
  - Image generation and editing: Stable Diffusion 1.5, SDXL, SD3, Flux, Qwen Image, Ideogram, Z-Image, Klein, Krea2.
  - Video generation: WAN 2.2, LTX 2.3, MiniMax H3.
  - Speech recognition with Whisper, and audio input with Gemma 4.
  - Speech synthesis: Qwen3 TTS, Kokoro, OuteTTS, Parler, Dia.
  - Music generation: ACE Step 1.5 and XL.
  - Model Context Protocol servers, tool calling, web search, a simple text database for retrieval, an integrated agent.
  - A bundled interface with chat, adventure, instruct and story modes, memory, world information, author's notes and character cards.
- **API [L]:** compatible with the KoboldAI, OpenAI and Ollama dialects, with the image APIs of the AUTOMATIC1111 web UI, Forge and ComfyUI, with Whisper transcription, with XTTS and with OpenAI speech. An Anthropic dialect and default port 5001 are summary items.
- **Supply-chain note [L]:** the README warns that a look-alike web site is a malicious fake.
- **Worth noting for NEXUS:** this is the closest existing thing to "one program runs every modality", built by linking several C and C++ engines into one binary and speaking every dialect clients already use. It is proof the breadth is achievable without Python.

### 2.6 LocalAI

- **What it is:** "open-source AI engine. Run any model - LLMs, vision, voice, image, video - on any hardware. No GPU required." MIT licence. **[L]**
- **Evidence [L]:** README partly read; release notes for 4.8.0, dated 2026-08-05.
- **What it can do [L]:** text generation; text to audio; audio to text; image generation; an OpenAI-compatible tools API; a realtime speech-to-speech API; embeddings; constrained grammars; downloads from Hugging Face; a vision API; object detection; a reranker API; peer-to-peer inference; a distributed mode built on PostgreSQL and NATS; Model Context Protocol; built-in agents; voice activity detection; a web interface.
- **Backends [L]:** "60+ backends including llama.cpp, vLLM, SGLang, transformers, whisper.cpp, diffusers, MLX, MLX-VLM", delivered through a backend gallery as container images.
- **Model sources [L]:** its gallery, and addresses with `huggingface://`, `ollama://` and `oci://` schemes, or a YAML description.
- **API [L]:** compatible with OpenAI, Anthropic and ElevenLabs; with Ollama since 4.2.0 (May 2026); with Open Responses since 3.10.0 (January 2026).
- **Acceleration [L]:** NVIDIA CUDA 12 and 13, AMD ROCm, Intel oneAPI and SYCL, Apple Metal, Vulkan, Jetson.
- **In 4.8.0 [L]:** an alpha `vllm.cpp` backend; 3D generation with its own endpoint; an `audio.cpp` backend; gallery variants; a GPU memory budget setting; new speech engines; a Valkey vector store; and a `bonsai` backend "for 1-bit and ternary quantized Qwen3 models".
- **Worth noting for NEXUS:** the architecture this plan recommends, one API in front of pluggable isolated backends, already exists here. The `bonsai` backend shows that low-bit language models are being served by others, which gives NEXUS's ternary path an outside comparison point.

### 2.7 Others, not re-checked

| Tool | Notes **[K]** |
|---|---|
| GPT4All | Desktop app on llama.cpp with GGUF models, a local-documents retrieval feature and an OpenAI-compatible local server. MIT licence. |
| text-generation-webui (re-read as TextGen in section 2.8) | Web interface with several loaders (llama.cpp, Transformers, ExLlama), chat and notebook modes, character cards, extensions, an OpenAI-compatible API. AGPL 3.0. |
| vLLM | Server for high-throughput GPU inference of safetensors repositories with an OpenAI-compatible API. Apache 2.0. The OSV database lists 194 advisories for it, 151 of them published in 2026 **[L]**, including code execution through shared-memory handles and through image files handed to an external renderer (page 08). |

### 2.8 Added from the review, read 2026-11-24

Sources for sections 2.8, 3.3, 4.7, 5.1 and 6.3: each project's README and licence file on its default branch, and the PyPI release record where one exists, all read on 2026-11-24 (review part F). Versions are the newest release on PyPI that day.

| Tool | What it is **[L]** | Models and interfaces **[L]** | Licence and version **[L]** | Worth noting for NEXUS |
|---|---|---|---|---|
| vLLM | A library and server for high-throughput inference | Quantisations FP8, MXFP8 and MXFP4, NVFP4, INT8, INT4, GPTQ and AWQ, GGUF, compressed-tensors and others; OpenAI-compatible server plus an Anthropic Messages API and gRPC; multi-LoRA | Apache 2.0; 0.34.0 (2026-11-16) | The advisory count in section 2.7 makes isolation and pinning mandatory if it is ever a backend. |
| TextGen (formerly text-generation-webui) | "A desktop app for local LLMs", now also shipped as portable builds for Linux, Windows and macOS with CUDA, Vulkan, ROCm and CPU options | GGUF through llama.cpp by default; ExLlamaV3, Transformers and ik_llama.cpp as further backends; prompts formatted with Jinja2 templates; OpenAI- and Anthropic-compatible chat, completions and messages routes with tool calling; LoRA training; an image-generation tab for Diffusers models | AGPL 3.0 | The repository moved to `oobabooga/textgen`; the row in section 2.7 is superseded. |
| Docker Model Runner | Pulls, runs and serves models from Docker Hub or any OCI registry, inside Docker Desktop, Docker Engine or as a standalone `dmr` binary | Backed by llama.cpp server images (`server-vulkan`, `server-cuda13`, `server-rocm`); TCP port 8080 by default, 12434 inside Docker Desktop | Apache 2.0 | Models as OCI artifacts are prior art for packaging a model with its extras (review F-G30). |
| llama-swap | One Go binary and one configuration file that start and stop local model servers on demand and hot-swap between them | Fronts any OpenAI- or Anthropic-compatible server (llama.cpp and forks, vLLM, stable-diffusion.cpp's server); also forwards the stable-diffusion.cpp `/sdapi/v1/*` routes and an audio task route; `POST /api/models/unload` | MIT | Prior art for the page 07 supervisor that starts one backend per model on demand. |
| LiteLLM | A Python library and a self-hosted gateway that calls more than 100 providers in the OpenAI format | Unified API, provider routing, keys | MIT for the open part; the licence file says some directories are under a separate licence; 1.110.3 (2026-11-24) | Reference for a provider capability map if remote providers are ever in scope (review F-G18). |
| MLX LM, mlx-vlm, mlx-audio | Text generation and fine-tuning (MLX LM), multimodal models with text, image, video and audio input (mlx-vlm), and speech, transcription, speech-to-speech and music (mlx-audio) on Apple silicon | Models from the Hub's `mlx-community`; conversion and quantisation to MLX; mlx-vlm has a FastAPI server; mlx-audio has an OpenAI-compatible REST API | MIT; 0.32.2 (2026-10-16), 0.8.1 (2026-11-23), 0.6.8 (2026-11-23) | The likeliest Apple backend family for P3 to P5 on macOS. |
| Unsloth and Unsloth Desktop | A desktop app and library to run and train models | Runs and trains language, MLX, GGUF, diffusion, embedding and audio models; exports GGUF, NVFP4 and FP8; OpenAI-compatible API; desktop port 8888 by default | Apache 2.0; 2026.11.10 (2026-11-23) | Its install scripts are piped to a shell, a pattern page 08 avoids; a large source of GGUF quantisations on the Hub. |

---

## 3. Workspace, retrieval and agent front ends

### 3.1 AnythingLLM

- **What it is:** "The all-in-one AI app". It does not run models itself by default; it connects to runners and cloud providers and adds workspaces, documents, agents and memory. **[L]** MIT licence **[K]**.
- **Evidence [L]:** README and documentation pages.
- **Features listed [L]:** dynamic model routing; automatic and user-managed memories; scheduled tasks; intelligent skill selection ("reducing token usage by up to 80% per query", their claim); a no-code agent builder; Model Context Protocol compatibility; multi-modal support; custom agents; multi-user mode with permissions (Docker only); workspace agents that browse the web; an embeddable chat widget (Docker only); many document types; drag and drop with citations; a developer API.
- **Language-model providers [L]:** any llama.cpp-compatible server, OpenAI and generic OpenAI-compatible servers, Azure OpenAI, AWS Bedrock, Anthropic, NVIDIA NIM, Google Gemini, Ollama, LM Studio, LocalAI, Together AI, Fireworks AI, Perplexity, OpenRouter, DeepSeek, Mistral, Groq, Cohere, KoboldCPP, LiteLLM, Text Generation Web UI, Apipie, xAI, Z.AI, Novita AI, PPIO, Gitee AI, Moonshot AI, Microsoft Foundry Local, CometAPI, Docker Model Runner, PrivateModeAI, SambaNova Cloud, Lemonade by AMD, Minimax, Cerebras, oMLX.
- **Embedders [L]:** a built-in native embedder (default), OpenAI, Azure OpenAI, Gemini, LocalAI, Ollama, LM Studio, Lemonade, OpenRouter, LiteLLM, Cohere, Voyage AI, Mistral, generic OpenAI-compatible.
- **Speech [L]:** transcription built in (default) or OpenAI; speech synthesis through the browser (default), a local Piper engine, OpenAI, ElevenLabs or a generic OpenAI-compatible service; speech input through the browser.
- **Vector databases [L]:** LanceDB (default), PGVector, Astra DB, Pinecone, Chroma and its cloud, Weaviate, Qdrant, Milvus, Zilliz.
- **Parts of the repository [L]:** frontend, server, document collector, Docker, embed widget, browser extension.
- **Desktop assistant [L]:** an overlay opened with a keyboard shortcut; needs desktop version 1.11.0 or later; limited on Linux.
- **Telemetry [L]:** on by default, with an opt-out setting.
- **Worth noting for NEXUS:** this is the list of what users expect *around* a model: workspaces, documents with citations, memory, agents, schedules. NEXUS already has middleware for several of these **[R]**. Telemetry on by default is a pattern not to copy.

### 3.2 Open WebUI

- **What it is:** a self-hosted, multi-user web front end for language models. **[L]** Its licence carries branding conditions **[K]**.
- **Evidence [L]:** the features page of its documentation.
- **Backends [L]:** Ollama, OpenAI, Anthropic, any OpenAI-compatible server.
- **Retrieval [L]:** 13 vector databases (ChromaDB and PGVector official; Qdrant, Milvus, Elasticsearch and others); hybrid search that combines keyword and vector search with a cross-encoder reranker; eight document-extraction engines (Tika, Docling, Azure, Mistral OCR, Datalab Marker, MinerU, PaddleOCR, custom).
- **Media [L]:** image generation and editing through GPT-Image, Gemini, ComfyUI "and more"; video generation through OpenAI, LiteLLM or OpenRouter video models; speech recognition and synthesis; hands-free voice and video calls; realtime voice.
- **Extending it [L]:** Python tools and functions; native Model Context Protocol over streamable HTTP; automatic discovery of OpenAPI servers; skills; prompts; code execution in the browser or in a terminal service, optionally isolated in Docker.
- **Working with it [L]:** model presets, memory, notes, channels.
- **Administration [L]:** role-based access control, groups, single sign-on through OIDC and LDAP, SCIM 2.0 provisioning, API keys, multi-factor authentication; analytics; a model-comparison arena with rankings; OpenTelemetry; storage on S3, Google Cloud Storage or Azure Blob; deployment with Docker, Kubernetes, Helm or pip; Redis for scaling.
- **Security notes [L]:** the OSV database lists 317 advisories for its Python package, 293 of them published in 2026.
- **Worth noting for NEXUS:** the fullest feature list of any front end, and a warning. A large Python web application with user-supplied code is a very large attack surface.

### 3.3 SillyTavern

- **What it is [L]:** "LLM Frontend for Power Users" (README, 2026-11-24). AGPL 3.0.
- **Not re-checked [K]:** character cards, personas and lorebooks as files that sit beside a model (page 02, section 3.9), and connections to many local and remote back ends. Its README now only links to its documentation, which was not read.
- **Worth noting for NEXUS:** a card or lorebook is content, shown and never followed as instructions (`UNX-SR-10`).

---

## 4. Image and video generation

### 4.1 ComfyUI

- **What it is:** a node-graph engine and interface for image, video, audio, 3D and text workflows. **[L]** GPL 3.0 licence **[K]**.
- **Evidence [L]:** README and the documentation changelog. Newest changelog entry seen: v0.41.1; the page shows no dates. Weekly release cycle.
- **Workflow features [L]:** node graphs with subgraphs; workflow templates; an "App Mode"; a local API; asynchronous queue; re-execution of only the changed parts of a graph; smart memory management for GPU and main memory with model offloading; quantised models; workflows saved as JSON or recovered from generated images and media; fully offline operation with switches to stay offline and to disable partner nodes; optional paid partner nodes; custom nodes; extra model search paths in a YAML file.
- **Model loading [L]:** full checkpoints, or separate diffusion models, autoencoders, text encoders, adapters, control models and upscalers. This is the same split as the component roles on page 03.
- **Built in [L]:** inpainting and outpainting, masks, model merging, upscaling, frame interpolation, segmentation, depth.
- **Output formats [L]:** 16-bit PNG, 32-bit EXR, 10-bit AVIF, high dynamic range.
- **Models named as supported [L]:**
  - Image: SD 1.5, SDXL, SD 3.5, Flux.1, Flux.2, Qwen Image, Z-Image, Hunyuan Image 2.1, HiDream, Lumina Image 2.0, Chroma, Anima, LongCat Image, Ideogram 4, Krea 2, MageFlow, Microsoft Lens, PixelDiT, Kandinsky 5, Ernie Image, Moss Image.
  - Image editing: Flux Kontext, Flux.2 Klein, Qwen Image Edit, HiDream E1.1 and O1, OmniGen2, Boogu, JoyImage Edit, MageFlow Edit, LongCat Image Edit.
  - Video: Wan 2.1 and 2.2, LTX-Video 2 and 2.3, HunyuanVideo 1.5, Kandinsky 5 Video, CogVideoX, Cosmos Predict2, Bernini-R, SCAIL 2, Mochi.
  - Audio with video: MiniMax H3, LTX-AV.
  - Audio: ACE-Step 1.5, Stable Audio 3, MiniMax Music 3, Yue 2.
  - 3D and vision: Hunyuan3D 2.1, TripoSplat, SeedVR2, SUPIR, Depth Anything 3, MoGe, SAM 3 and 3.1, RT-DETRv4, BiRefNet.
  - Text: Gemma 3 and 4, Qwen3, Qwen3.5, Qwen3-VL.
- **Recent changes [L]:** v0.41.0 added a newer Flux image model; v0.40.0 added an asset system behind a switch.
- **Runs on [L]:** a desktop application for Windows and macOS, a portable Windows build, manual installation, a command-line installer, and a paid cloud service. GPUs: NVIDIA, AMD (Linux and Windows), Intel Arc, Apple Silicon, and three further accelerator vendors. Python 3.13 recommended.
- **Security notes [L]:** a custom-node installation endpoint that led to remote code execution (CVE-2024-21574) and a path traversal in a popular node pack (CVE-2024-21575). Custom nodes are arbitrary Python code.
- **Worth noting for NEXUS:** the reference for generative media. Three lessons: models are loaded as separate, typed parts; a workflow is data that travels inside the result; and the extension mechanism is the weak point.

### 4.2 AUTOMATIC1111 Stable Diffusion web UI

- **What it is:** the long-standing browser interface for Stable Diffusion. AGPL 3.0 licence **[K]**.
- **Evidence [L]:** the Features wiki page (last edited 2024-12-15), partly read, and the releases page. Newest release 1.10.1, marked latest; the page shows a day and month but no year.
- **Features confirmed word for word [L]:** SD-XL base and refiner; SD2 variation models; InstructPix2Pix; extra networks; textual inversion; LoRA and further LoRA types; hypernetworks; Alt-Diffusion; Stable Diffusion 2.0; depth-guided model; SD2 inpainting model; outpainting; inpainting with a dedicated model, masked-content modes, inpaint area, masking mode and alpha mask; colour sketch; prompt matrix; Stable Diffusion upscale; unlimited prompt length; the `BREAK` keyword; attention and emphasis syntax; loopback; X/Y/Z plot; prompt search and replace; prompts from a file or text box.
- **Features from the unread part, summary only:** resizing modes; sampler selection; seed resize; variations; styles; negative prompt; image interrogation; prompt editing and alternating words; high-resolution fix; upscalers; composable diffusion; interrupt; support for 4 GB cards; tiny preview autoencoder; face restoration; checkpoint merger; saving, loading and caching models; prompt validation; reading generation settings from PNG files; settings; file-name patterns; user scripts; interface configuration; ESRGAN; alternative image-to-image test; soft inpainting; clip skip; extra noise.
- **Model files [K]:** `.ckpt` and safetensors checkpoints, with adapters, embeddings and hypernetworks kept in their own folders.
- **State [L]:** another project's README, read the same day, describes it as "almost static now" (see Forge).
- **Worth noting for NEXUS:** the feature names users know: high-resolution fix, X/Y/Z plot, styles, PNG info. Its checkpoint and extension habits come from the pickle era.

### 4.3 Forge and Forge Neo

- **Forge [L]:** a platform on top of the web UI above, built with Gradio and based on its version 1.10.1. It added Flux in 4-bit and GGUF forms (Q8_0, Q5_0, Q5_1, Q4_0, Q4_1). The README says "Under Construction" and its status table's last tests are dated 2024.
- **Forge Neo [L]:** a continuation of Forge on Gradio 4.40.0. Models listed: Moss-Image, Qwen-Image-2.1, Krea 2, Anima, Flux.2-Klein (4B and 9B), Ernie-Image, PiD 1.5, Z-Image, Wan 2.2 (14B), Mugen, Qwen-Image and its edit model, Flux Kontext, Lumina-Image-2.0, Chroma1-HD. SD2 and SD3 support was removed. It uses "mixed precision" files with names such as fp8 scaled and 4-bit and 8-bit mixed formats. One 4-bit scheme is marked deprecated and the bitsandbytes dependency was removed. GGUF appears, unticked, in a list headed "Removed Features", so its status is unclear. It recommends a recent PyTorch with CUDA 13 and Python 3.13.
- **Worth noting for NEXUS:** number encodings in the image world change fast and differ per tool. That supports the plan's rule to treat them as named encodings of the same roles, and to pass them through unchanged.

### 4.4 InvokeAI

- **What it is:** an image studio with a web server and a React interface. **[L]** Apache 2.0 licence **[K]**.
- **Evidence [L]:** README and the 6.13.0 release notes, partly read. A 6.14.0 release candidate exists. The release page shows a day and month but no year.
- **What it can do [L]:** a unified canvas; workflows and nodes; boards and a gallery; a model manager; upscaling; an embedding manager; segment-anything models.
- **Models [L]:** SD 1.5, SD 2.0, SDXL, SD 3.5, CogView 4, the FLUX family (Dev, Schnell, Kontext, Krea, Redux, Fill, FLUX.2 Dev and Klein), Z-Image, Krea 2, Anima, Qwen Image and Edit, Ideogram 4, ERNIE-Image, and API-only models from outside providers.
- **Formats [L]:** "ckpt, diffusers, and some gguf models".
- **In 6.13.0 [L]:** a newer Qwen image model, external API models, a custom-node manager, a multi-user mode, and "Expand Prompt" and "Image to Prompt" functions that use a local text model and a vision-language model.
- **Security notes [L]:** ten advisories in the OSV database for its Python package.
- **Worth noting for NEXUS:** the canvas and gallery are the reference for a creator-facing interface. It already uses a local language model to help write prompts, which is the kind of cross-modal help a composite makes natural.

### 4.5 stable-diffusion.cpp

- **What it is:** "Diffusion model(SD,Flux,Wan,...) inference in pure C/C++", built on the same tensor library as llama.cpp, with no external dependencies. **[L]** MIT licence **[K]**.
- **Evidence [L]:** README read in full. It says the project is under active development.
- **Models [L]:**
  - Image: SD 1.x, SD 2.x, SD-Turbo, SDXL, SDXL-Turbo, SD3 and SD3.5, FLUX.1 dev and schnell, FLUX.2 dev and klein, Lens, Chroma, Chroma1-Radiance, Qwen Image and 2.1, PiD, LongCat Image, Z-Image, MiniT2I, SenseNova U1.5, Ovis-Image, Anima, ERNIE-Image, Boogu Image, Krea2, Mage-Flow, SeFi-Image, HiDream-O1-Image, Ideogram4, LLaDA-Image, Ming-Image Design, PixArt.
  - Editing: FLUX.1-Kontext-dev, Qwen Image Edit, and edit variants of four other families.
  - Video: Wan 2.1 and 2.2, MiniMax-H3, LTX 2.3 and 2.5, HunyuanVideo 1.5, LingBot-Video.
  - Extras: PhotoMaker, image-prompt adapters for SD 1.5 and SDXL, ControlNet for SD 1.5, a detail-fixing pass, LoRA, latent-consistency models, a tiny preview autoencoder, ESRGAN upscaling.
- **Formats [L]:** `.ckpt`, `.pth`, `.pt`, safetensors and GGUF. A convert mode writes GGUF or safetensors.
- **Backends [L]:** CPU with AVX, AVX2 and AVX512; CUDA; Vulkan; Metal; OpenCL; SYCL. Linux, macOS, Windows, Android.
- **Samplers [L]:** Euler ancestral, Euler, Heun, DPM2, DPM++ 2M and its second version, DPM++ 2S ancestral, ER-SDE, LCM. Flash attention and tiled autoencoder decoding are available.
- **Bindings [L]:** Go, C#, Python, **Rust**, Flutter. Used by KoboldCpp, LocalAI and others. An embedded web interface since 2026-04-11.
- **Worth noting for NEXUS:** the strongest candidate for the first image and video backend: permissive licence, no Python, GGUF and safetensors, a Rust binding, and it reads pickle formats itself, which NEXUS would keep disabled.

### 4.6 Others, not re-checked

| Tool | Notes **[K]** |
|---|---|
| SD.Next (re-read in section 4.7) | A fork of the AUTOMATIC1111 web UI built around the Diffusers library, with many model families and several compute backends. |
| Fooocus | A simplified interface for SDXL with presets. In maintenance mode. |
| SwarmUI (re-read in section 4.7) | A modular interface that drives ComfyUI as its engine, with multi-GPU and multi-backend support. |
| Draw Things (re-read in section 4.7), DiffusionBee | Native Apple applications for local image generation. |

### 4.7 Added from the review, read 2026-11-24

Sources for sections 2.8, 3.3, 4.7, 5.1 and 6.3: each project's README and licence file on its default branch, and the PyPI release record where one exists, all read on 2026-11-24 (review part F). Versions are the newest release on PyPI that day.

| Tool | What it is **[L]** | Models and files **[L]** | Licence **[L]** | Worth noting for NEXUS |
|---|---|---|---|---|
| ComfyUI Desktop | A packaged ComfyUI: a stable ComfyUI release, the ComfyUI frontend, ComfyUI-Manager (installed with pip when `--enable-manager` is set) and `uv`. On start it installs the Python dependencies with `uv` and starts the ComfyUI server | Model paths in `extra_models_config.yaml`: `%APPDATA%\ComfyUI\` on Windows, `~/Library/Application Support/ComfyUI/` on macOS, `~/.config/ComfyUI/` on Linux; the install folder is written there as `base_path` | GPL 3.0 | The store reader of `UNX-DET-14` reads this file. Installing dependencies at start-up is a supply-chain step NEXUS does not copy. |
| ComfyUI-Manager | An extension that installs, removes, disables and enables custom nodes, with the Comfy registry as its source | Version 3.38 was a security patch that moved the Manager's data to a protected path; `uv` support since 3.16 | GPL 3.0 | Custom nodes are code; a workflow that names them is reported, never installed by NEXUS (page 02, section 3.9). |
| ComfyUI-GGUF | Custom nodes that load GGUF files for transformer and DiT image models, and a quantised T5 text encoder | GGUF files placed in `ComfyUI/models/unet`; needs the `gguf` Python package | Apache 2.0 | The reason image models now ship as GGUF; its converter rules are on page 04, section 6. |
| SwarmUI (re-read in section 4.7) | A modular image and video generation web interface, formerly StableSwarmUI, version 0.9.8 beta in its README | Image, video and some audio models; can use the AUTOMATIC1111 web UI as a backend | MIT | Drives other engines as backends, as page 07 plans for NEXUS. |
| SD.Next | A web interface for generating and editing images and video with many diffusion model families | LoRA, ControlNet and IP-Adapters; CUDA, ROCm, Intel OneAPI, OpenVINO and CPU | Apache 2.0 | Broadest hardware coverage of the image front ends read. |
| Stability Matrix | A package manager for image front ends with a shared model store | Imports a model to the folder for its type, downloads Civitai metadata files and preview images, finds metadata for existing models | AGPL 3.0 | The closest existing "one store for all image tools"; a store reader target for `UNX-DET-14`. |
| Spandrel | A library that "automatically detects the model architecture and hyperparameters from model files" | Mainly `.pth`, also TorchScript and safetensors; the README says to use `.safetensors` files "for guaranteed security" | MIT; 0.4.2 (2026-02-21) | Prior art for the fingerprint rules of page 04 for upscalers and restorers. |
| WanGP (Wan2GP) | A front end for video, image, audio, speech and 3D generation on modest GPUs | int8, fp8, GGUF, NVFP4 and Nunchaku checkpoints; LoRAs reused from other apps; an API; optional web search, off by default | Its own "WanGP Community License 2.0", not an open-source licence by name; read it before any use | Shows how many model families one local video app covers. |
| FramePack | Video generation by next-frame-section prediction, with a desktop package | One-click package with CUDA 12.6 and PyTorch 2.6 | Apache 2.0 | A video model kind with its own runtime needs. |
| Draw Things | Apple app for image generation; a community repository holds its model, sampler and trainer code | A command-line tool and a gRPC server for CUDA Linux; model files such as `flux_2_klein_4b_q6p.ckpt` in its own format **[K]** | GPL 3.0 for the community code; a contributor licence agreement is required | Its `.ckpt` files are not PyTorch checkpoints by that name alone; detection goes by bytes. |

---

## 5. Speech and audio engines

All **[K]** unless marked; five were re-read on 2026-11-24 (section 5.1). All are candidates for the speech phase.

| Tool | What it does | Model files | Notes |
|---|---|---|---|
| whisper.cpp | Speech recognition in C and C++ | Legacy GGML `.bin` files | MIT licence. Same family as llama.cpp. LocalAI lists it as a backend **[L]**. |
| faster-whisper | Speech recognition on CTranslate2 | CTranslate2 folders | 8-bit and 16-bit variants. |
| Piper | Fast local speech synthesis | ONNX plus a JSON description per voice | Used by AnythingLLM as its local option **[L]**. Its licence situation changed when development moved; check before bundling. |
| Kokoro | Small, high-quality speech synthesis | ONNX or PyTorch, plus voice vectors | Served by KoboldCpp **[L]**. |
| Coqui XTTS and successors | Multilingual synthesis with voice cloning | PyTorch | Model licence restricts commercial use. Voice cloning needs consent rules (page 08). |
| Retrieval-based voice conversion | Voice conversion | Pickle `.pth` plus an index file | Pickle only. Refused until converted. |
| Silero VAD | Voice activity detection | ONNX | LocalAI uses it **[L]**. |
| Music models (ACE-Step, Stable Audio) | Text to music | safetensors | Run by ComfyUI and KoboldCpp **[L]**. |


### 5.1 Re-read on 2026-11-24

Sources for sections 2.8, 3.3, 4.7, 5.1 and 6.3: each project's README and licence file on its default branch, and the PyPI release record where one exists, all read on 2026-11-24 (review part F). Versions are the newest release on PyPI that day.

| Tool | What it is **[L]** | Licence and version **[L]** | Worth noting for NEXUS |
|---|---|---|---|
| sherpa-onnx | One ONNX-based runtime for speech recognition, speech synthesis, source separation, speaker identification, diarisation and verification, language identification, audio tagging, voice activity detection, keyword spotting, punctuation, speech enhancement and forced alignment, on Android, iOS, Windows, macOS, Linux and HarmonyOS | Apache 2.0; 2.0.3 (2026-11-22) | A single candidate backend for most of P4 (`UNX-RUN-19`). |
| whisper.cpp | Whisper speech recognition in plain C and C++, with Metal, Core ML, Vulkan, CUDA and ROCm support, integer quantisation and a C API | MIT | Models in its own `ggml` format (page 02). |
| faster-whisper | Whisper on CTranslate2; the README states up to four times faster than the reference for the same accuracy, with 8-bit quantisation on CPU and GPU; decodes audio with PyAV, so no system FFmpeg | MIT; 1.2.1 (2025-10-31) | The newest CTranslate2 needs CUDA 12 and cuDNN 9, a hardware-matching point for `UNX-RUN-23`. |
| Piper (`OHF-Voice/piper1-gpl`) | Fast local speech synthesis that embeds espeak-ng for phonemisation; the Open Home Foundation is looking for maintainers | GPL 3.0 or later (`piper-tts` 1.8.0, 2026-09-04) | The move to GPL matters for bundling (`UNX-D6`); voices have their own licences. |
| Kokoro | Inference library for the 82-million-parameter Kokoro model, Apache-licensed weights | Apache 2.0; 0.9.4 (2025-04-05) | Its examples install espeak-ng separately, so the phonemizer is an outside dependency with its own licence. |

---

## 6. Libraries, runtimes and hubs

### 6.1 Libraries and runtimes

| Name | Role | Advisory count in the OSV database on 2026-11-23 **[L]** | Notes **[K]** |
|---|---|---|---|
| Transformers | Reference Python library for most model families | 56 (22 published in 2026) | Loading custom code from a repository is the main risk. |
| Diffusers | Reference Python library for diffusion pipelines | 5 (all published in 2026) | At least three are bypasses of the custom-code safeguard. |
| PyTorch | Training and inference framework | 44 | Includes code execution through checkpoint loading even with the restricted loader. |
| ONNX (the format library) | Reading and writing ONNX | 30 (20 published in 2026) | Path traversal through external data, and file-write races. |
| ONNX Runtime | Graph execution with many hardware providers | 0 recorded for the Python package | Candidate isolated backend for ONNX speech and vision models. |
| Keras | Model format and framework | 40 (26 published in 2026) | Repeated safe-mode bypasses. |
| picklescan | Scanner for pickle files | 92 (32 published in 2026) | The scanner itself is bypassed regularly. |
| Gradio | Web interface toolkit used by several UIs above | 101 (32 published in 2026) | |
| llama-cpp-python | Python binding of llama.cpp | 2 | |
| MLX | Apple Silicon array framework | 4 | Parser overflows in its loaders. |
| safetensors, huggingface-hub, gguf, mlx-lm (Python) | Format and hub libraries | 0 recorded | |
| safetensors, candle-core, ort, tokenizers, minijinja (Rust crates) | Rust libraries NEXUS could build on | 0 recorded | |
| memmap2 (Rust crate) | Memory mapping, already a dependency | One advisory, RUSTSEC-2026-0186, fixed in 0.9.11 | The repository pins 0.9.12 **[R]**, so it is not affected. |

"0 recorded" means the database had no entry for that package name on that day. It does not mean the software has no flaws.

Other runtimes worth knowing **[K]**: candle (a Rust machine-learning framework with examples for language, speech and image models), MLX and its language, vision and audio companions (Apple Silicon), OpenVINO (Intel), TensorRT (NVIDIA), ExecuTorch and LiteRT (mobile).

### 6.2 Hubs

| Hub | What it provides | Tagging model |
|---|---|---|
| Hugging Face Hub | Repositories of models, data sets and demos; gated access; malware and pickle scanning **[K]** | `pipeline_tag`, `library_name`, licence, language, base model and free tags in the model card. The task list is on page 03 **[L]**. |
| Ollama library | Named models with tags per size and quantisation **[K]** | Capability labels per model **[K]** |
| Civitai (the main image-model sharing site) | Checkpoints, adapters, control models, workflows, wildcards and poses | 23 model types, 17 file types, 122 base-model names and 4 base-model types in its public enum list **[L]** (2026-11-24), mapped on page 03; hash kinds for matching local files **[K]** |
| LocalAI gallery | Model and backend definitions **[L]** | YAML descriptions |

### 6.3 Training and merging tools, as metadata sources

The owner decided on 2026-11-24 that producing models (training, fine-tuning, merging, quantising) is in scope (`UNX-RSH-08`). These tools are therefore both prior art for that work and sources of the metadata detection reads. Sources for sections 2.8, 3.3, 4.7, 5.1 and 6.3: each project's README and licence file on its default branch, and the PyPI release record where one exists, all read on 2026-11-24 (review part F). Versions are the newest release on PyPI that day.

| Tool | What it is **[L]** | Licence and version **[L]** | Metadata it leaves |
|---|---|---|---|
| kohya sd-scripts and Kohya's GUI | Training scripts for diffusion models, and a Gradio interface over them; LoRA, LoHa, LoKr, DreamBooth, fine-tuning and textual inversion | Apache 2.0 (both) | The `ss_*` keys in LoRA safetensors headers that page 04 reads, now read from `train_network.py` **[L]** (2026-11-24): every value is a string, several hold JSON (`ss_datasets`, `ss_tag_frequency`, `ss_dataset_dirs`, `ss_reg_dataset_dirs`, `ss_bucket_info`, `ss_network_args`), and `ss_sd_scripts_commit_hash`, `ss_new_sd_model_hash` and `ss_training_comment` are among them. `networks/lora.py` adds `sshs_model_hash` and `sshs_legacy_hash`, and `library/sai_model_spec.py` defines ModelSpec 1.0.1 `modelspec.*` keys (architecture, implementation, title and resolution required; `merged_from` among the optional ones). `--no_metadata` keeps six `ss_*` keys plus `modelspec.*`. A file name other than `.safetensors` is saved with `torch.save`, which is pickle. README changelog: 0.13.1 (2026-11-23). The GUI's TOML configuration names model folders. |
| AI Toolkit (ostris) | A training suite for image and video diffusion models, GUI or command line, configured by YAML | MIT | LoRA files with Diffusers-style layer names. |
| mergekit | A toolkit for merging pre-trained language models out of core, driven by a YAML merge configuration; it writes a `README.md` for the merged model | LGPL 3.0 only; 0.1.5 (2026-10-20) | The merge recipe and card, the evidence for the `merge` relation on page 03. |

**mergekit, further facts [L]** (README, `docs/merge_methods.md`, `mergekit/card.py`, 2026-11-24): methods include linear, slerp, nuslerp, task_arithmetic, ties, dare_ties, della, breadcrumbs, model_stock, arcee_fusion and passthrough; `base_model` is required for the task-vector methods. A merge writes `mergekit_config.yml` and a card whose front matter lists the Hugging Face ids of the referenced models and LoRAs under `base_model`; local paths appear only as plain text in the card body. `mergekit-extract-lora` produces a PEFT-compatible adapter from a fine-tune and its base without calibration data. While writing the card it calls the Hub's `repo_exists()` for paths that look like repository ids, so an offline merge must use absolute local paths.

### 6.4 Model production tools, read 2026-11-24

Added for phase `UNX-P9` on page 09. Sources: each project's README, licence file and the named source files on its default branch, and its PyPI release record, all read on 2026-11-24. Versions are the newest PyPI release that day unless another source is named. Advisories are on page 08, section 4.5.

| Tool | What it does **[L]** | Licence and version **[L]** | Worth noting for NEXUS |
|---|---|---|---|
| Hugging Face TRL | Trainers for supervised fine-tuning, GRPO (also asynchronous with a vLLM server), DPO and reward models; LoRA and QLoRA through PEFT; `trl sft` and `trl dpo` commands with flags or YAML; datasets in "standard" or "conversational" (`messages`) form | Apache 2.0; 1.18.2 (2026-11-19), classed "Pre-Alpha" despite the 1.x version | The reference library for text production (`UNX-RUN-28`). The pre-alpha class is one more reason to pin exactly. |
| Hugging Face PEFT | An adapter library (LoRA and many other kinds), not a trainer; an adapter is `adapter_config.json` plus `adapter_model.safetensors`; `merge_and_unload()` folds an adapter into its base | Apache; 0.22.0 (2026-11-19) | The legacy `adapter_model.bin` is pickle; PEFT loads it with `weights_only=True` (`save_and_load.py`), which page 08 does not treat as safe. |
| Axolotl | Full fine-tuning, LoRA, QLoRA, quantisation-aware training, preference tuning (DPO, IPO, KTO, ORPO, SimPO) and GRPO from one YAML file; `merge-lora`, and a GGUF `export` that calls an external llama.cpp checkout | Apache 2.0 per the README (the PyPI licence field is empty); 0.21.1 (2026-10-27) | Telemetry is on by default (PostHog) and is switched off with `AXOLOTL_DO_NOT_TRACK=1` or `DO_NOT_TRACK=1`; the install documentation pipes a script into a shell. |
| LLaMA-Factory | Continued pre-training, supervised and multimodal fine-tuning, reward modelling, PPO, DPO, KTO, ORPO and SimPO; full, freeze, LoRA, OFT and 2- to 8-bit QLoRA; YAML through `llamafactory-cli train`, a Gradio web UI and an OpenAI-style API server; Alpaca and ShareGPT datasets with `images`, `videos` and `audios` columns | Apache 2.0; 0.9.5 (2026-05-30) | Four advisories, one through its Chat API: never expose its web UI or API beyond loopback. |
| torchtune | YAML recipes for full, LoRA and QLoRA fine-tuning, distillation, DPO, PPO, GRPO and QAT | BSD 3-Clause; 0.6.1 (2025-04-07) | "No longer actively maintained" per its README: not used for new work. |
| Unsloth (addition to section 2.8) | LoRA, QLoRA, full fine-tuning, pre-training, RL, GRPO, DPO and FP8 for language, vision, diffusion, embedding and audio models | Core Apache 2.0; the companion `unsloth_zoo` is LGPL 3.0 or later (2026.11.10); the Studio web UI has its own AGPL 3.0 licence file | Studio can bind all interfaces and open a public link; only loopback with a password fits `UNX-SR-24`. winget is offered beside the piped installers. |
| MLX LM (addition to section 2.8) | `mlx_lm.lora` trains LoRA, or QLoRA on a quantised model, from `train.jsonl` and `valid.jsonl` in `chat`, `tools`, `completions` or `text` form; `mlx_lm.fuse` merges and exports GGUF for some architectures in fp16; `mlx_lm.convert` quantises | MIT; 0.32.2 | `trust_remote_code` defaults to off in `lora.py`. The Apple-silicon production path. |
| llama.cpp tools | `convert_hf_to_gguf.py` (output types f32, f16, bf16, q8_0, tq1_0, tq2_0, auto; `--mmproj` for multimodal encoders); `llama-imatrix` builds an importance matrix from a calibration text; `llama-quantize` writes more than thirty types and records `quantize.imatrix.*` keys; `llama-finetune` (examples/training) trains all parameters from a raw text file into a full GGUF | MIT; Python `gguf` 0.19.0 | The one pinned conversion step of `UNX-RUN-32`. Its README calls fine-tuning "very much WIP", for FP32 models. `quantize.imatrix.file` can hold a local path. |
| OneTrainer | Fine-tuning, LoRA, embeddings and autoencoder fine-tuning for many image models and Hunyuan Video; LoRA, LoHa, OFT 2 and LoKr; captioning and masking tools; outputs in Diffusers, single-file, Kohya, PEFT and Comfy layouts | AGPL 3.0; no version read | Copyleft: a separate process only. |
| SimpleTuner | One pipeline for image, video and audio generative models (Flux, Wan, LTX Video, Hunyuan Video, ACE-Step and others); LoRA, LyCORIS and full training; JSON dataloader with text-file captions | AGPL 3.0 or later; 4.12.1 (2026-11-17) | Covers the most modalities. Its web UI, single sign-on and S3 training are not used. |
| musubi-tuner | LoRA training for video and image models (HunyuanVideo, Wan 2.1 and 2.2, FramePack, FLUX.2, Qwen-Image and others); TOML dataset configuration with caption sidecars | Apache 2.0 for most code per the README, Tencent licences for two folders, no licence file found; 0.3.6 (`pyproject.toml`) | Metadata keys not verified. |
| Diffusers training examples | DreamBooth and LoRA scripts for SD, SDXL, SD3, Flux, Flux 2, Sana, HiDream, Qwen Image and others, text-to-image fine-tuning, textual inversion, CogVideoX LoRA; output `pytorch_lora_weights.safetensors` and a model card | Apache 2.0; diffusers 0.43.0 (2026-11-12) | Plain scripts with flags: the simplest reference for image production. |
| Piper (`OHF-Voice/piper1-gpl`) | `python3 -m piper.train fit` (VITS through PyTorch Lightning), fine-tuning from an existing checkpoint, `export_onnx` to `<voice>.onnx` plus `.onnx.json`; dataset `metadata.csv` with `\|` separators | GPL 3.0 or later; piper-tts 1.8.0 (2026-09-04) | Training checkpoints are Lightning `.ckpt`, which is pickle. Development moved from `rhasspy/piper`. |
| Applio and RVC WebUI | Voice-conversion training: preprocess, pitch extraction, train, index; a blender for two `.pth` files; ONNX export | MIT; Applio 3.7.2 (its configuration template) | Output is a pickle `.pth`, and Applio's reader falls back to `weights_only=False`. Prior art only: voice-conversion training is not in `UNX-P9` (`UNX-D14`). Its `model_hash` hashes settings, not weights. |
| ComfyUI merge nodes | Simple, block-wise, add and subtract merges of models and text encoders, and checkpoint save nodes | GPL 3.0 | A saved checkpoint embeds the whole workflow and prompt as metadata unless `--disable-metadata` is set. |
| llm-compressor | Calibrated and simple post-training quantisation (GPTQ, AWQ, SmoothQuant, AutoRound, rotations) to the compressed-tensors format; writes the applied `recipe.yaml`, appending to an earlier one | Apache 2.0; 0.15.0 | The maintained successor to AutoAWQ. |
| GPTQModel | GPTQ, AWQ, calibration-free RTN, QQQ, FP8 and others with a calibration configuration; writes `quantize_config.json` with a `meta` field naming the quantiser | Apache 2.0; 7.12.2 | |
| AutoAWQ | AWQ quantisation | MIT; 0.2.9 | "Officially deprecated" per its README: not used. |
| ExLlamaV3 | `convert.py` to EXL3 at a target bits per weight, with per-part bit settings, a recipe file and calibration data (a bundled mix by default) | MIT; 1.6.7 | Output metadata not verified. |
| Optimum, Olive, coremltools | Export and optimisation to ONNX, OpenVINO and ExecuTorch (Optimum); fine-tuning, conversion and quantisation for CPUs, GPUs and NPUs (Olive, from its PyPI summary only); conversion to Core ML (coremltools) | Apache, 2.3.0; MIT, 0.13.0; BSD, 9.0 | Later conversion targets; the metadata they write was not read. |

---

## 7. Who can do what

Only statements read on 2026-11-23 are listed. A tool missing from a row was not seen to state it.

### 7.1 Text and surrounding features

| Capability | Tools that state it **[L]** |
|---|---|
| OpenAI-compatible API | LM Studio, Jan, llama.cpp, KoboldCpp, LocalAI |
| Anthropic-compatible API | LM Studio, llama.cpp, LocalAI |
| Ollama-compatible API | KoboldCpp, LocalAI |
| Responses-style API | LM Studio (stateful, with chained response ids), llama.cpp, LocalAI |
| Embeddings | llama.cpp, LocalAI, AnythingLLM (built-in embedder) |
| Reranking | llama.cpp, LocalAI, Open WebUI (as part of hybrid search) |
| Image input to language models | llama.cpp, KoboldCpp, LocalAI, AnythingLLM |
| Audio input to language models | llama.cpp, KoboldCpp |
| Video input to language models | llama.cpp |
| Tool calling | llama.cpp, KoboldCpp, LocalAI, LM Studio, Open WebUI |
| Model Context Protocol | LM Studio, Jan, KoboldCpp, LocalAI, AnythingLLM, Open WebUI |
| Output constrained by schema or grammar | llama.cpp, LocalAI |
| Parallel requests and batching | llama.cpp, LM Studio |
| Draft-model or multi-token acceleration | llama.cpp, LM Studio, Jan |
| Several models behind one server | llama.cpp (router mode, summary), Jan (uses that mode) |
| Chat with documents | LM Studio, AnythingLLM, Open WebUI, KoboldCpp |
| Memory across chats | AnythingLLM, Open WebUI |
| Agents | AnythingLLM (also scheduled tasks), LocalAI, KoboldCpp |
| Web search | Jan, KoboldCpp, AnythingLLM |
| Multi-user with permissions | AnythingLLM (Docker only), Open WebUI |
| Headless daemon | LM Studio, llama.cpp, LocalAI |
| Distributed or peer-to-peer inference | LocalAI |
| "Does it fit" guidance | Jan |

### 7.2 Media

| Capability | Tools that state it **[L]** |
|---|---|
| Text to image | ComfyUI, AUTOMATIC1111, Forge, Forge Neo, InvokeAI, stable-diffusion.cpp, KoboldCpp, LocalAI; Open WebUI through providers |
| Image editing by instruction | ComfyUI, stable-diffusion.cpp, KoboldCpp, InvokeAI, Forge Neo |
| Inpainting and outpainting | ComfyUI, AUTOMATIC1111 |
| Control models | ComfyUI, stable-diffusion.cpp (SD 1.5) |
| Adapters (LoRA) | ComfyUI, AUTOMATIC1111, stable-diffusion.cpp |
| Upscaling | ComfyUI, AUTOMATIC1111, InvokeAI, stable-diffusion.cpp |
| Node workflows | ComfyUI, InvokeAI |
| Canvas editing | InvokeAI |
| Text or image to video | ComfyUI, Forge Neo, stable-diffusion.cpp, KoboldCpp, LocalAI; Open WebUI through providers |
| Speech recognition | KoboldCpp, LocalAI, AnythingLLM, Open WebUI |
| Speech synthesis | KoboldCpp, LocalAI, AnythingLLM, Open WebUI |
| Realtime voice | LocalAI, Open WebUI |
| Music generation | ComfyUI, KoboldCpp |
| 3D generation | ComfyUI, LocalAI |
| Image API dialects of other tools | KoboldCpp (AUTOMATIC1111, Forge and ComfyUI dialects) |
| Runs fully offline, stated | ComfyUI, Jan |

---

## 8. Patterns worth copying, and patterns to avoid

### 8.1 Worth copying

1. **Speak the dialects clients already use.** KoboldCpp, LocalAI, llama.cpp and LM Studio all answer in several API dialects **[L]**. A client written for one of them should work against NEXUS unchanged.
2. **One API, pluggable isolated engines.** LocalAI's backend gallery **[L]** is the model for this plan's backend protocol.
3. **Models as typed parts.** ComfyUI loads denoiser, autoencoder, text encoders and adapters separately **[L]**. llama.cpp loads model and projector separately **[L]**. The composite formalises what users already do by hand.
4. **Plain words for fit and size.** Jan's three fit labels and three size choices **[L]**.
5. **Daemon apart from window.** LM Studio's headless daemon **[L]**.
6. **Workflow travels with the result.** ComfyUI stores the graph in the output **[L]**. This is provenance and reproducibility for free.
7. **An offline switch that means it.** ComfyUI's offline and no-partner switches **[L]**.
8. **Guard the local API.** Jan's trusted hosts **[L]** and LM Studio's permission keys **[L]**.
9. **Memory budgets across model kinds.** ComfyUI's memory management and LocalAI's GPU budget setting **[L]**.

### 8.2 To avoid

1. **Extensions that are arbitrary code** installed from the interface. The ComfyUI advisory above **[L]** is the usual result.
2. **Unauthenticated management APIs** on a local port. See the Ollama advisory **[L]**.
3. **Using a digest or a name from a manifest as a file path** without confinement. See the Ollama advisories **[L]**.
4. **Rendering templates from model files** with a full template engine. See the llama-cpp-python advisory **[L]**.
5. **Pickle checkpoints as a normal input.**
6. **Telemetry on by default** **[L]** (AnythingLLM).
7. **A large Python web stack inside the trusted core.** The advisory counts for web toolkits and web front ends **[L]** are far higher than for small native engines.
8. **Unclear download sources.** KoboldCpp has to warn its users about a fake site **[L]**. Signed installers and one official source matter.

---

## 9. Not reviewed, and how to refresh

**Named but not reviewed:** LibreChat, Lobe Chat, Msty, Chatbox, Cherry Studio, Page Assist, Lemonade, oMLX, Text Generation Inference, SGLang, TabbyAPI, MLC-LLM, exo, Krita AI Diffusion, Pinokio. They belong in the next pass.

**To refresh this page:**

1. Re-read each **[L]** source listed in section 10 and update the date at the top of the entry.
2. Re-run the advisory queries on page 08, section 9.
3. Promote **[K]** entries to **[L]** by reading the project's own page, or leave them marked.
4. Record anything that was removed, with the date. Removed features are information too.

---

## 10. Sources

- Added 2026-11-24 (review part F), read that day: the README and licence file on the default branch of `SillyTavern/SillyTavern`, `BerriAI/litellm`, `mostlygeek/llama-swap`, `Comfy-Org/desktop`, `mcmonkeyprojects/SwarmUI`, `vladmandic/sdnext`, `LykosAI/StabilityMatrix`, `Comfy-Org/ComfyUI-Manager`, `city96/ComfyUI-GGUF`, `chaiNNer-org/spandrel`, `deepbeepmeep/Wan2GP`, `lllyasviel/FramePack`, `ml-explore/mlx-lm`, `Blaizzy/mlx-vlm`, `Blaizzy/mlx-audio`, `drawthingsai/draw-things-community`, `k2-fsa/sherpa-onnx`, `ggml-org/whisper.cpp`, `SYSTRAN/faster-whisper`, `OHF-Voice/piper1-gpl`, `hexgrad/kokoro`, `vllm-project/vllm`, `oobabooga/text-generation-webui`, `docker/model-runner`, `kohya-ss/sd-scripts`, `bmaltais/kohya_ss`, `ostris/ai-toolkit`, `unslothai/unsloth` and `arcee-ai/mergekit` on GitHub; PyPI release records for `litellm`, `mlx-lm`, `mlx-vlm`, `mlx-audio`, `sherpa-onnx`, `faster-whisper`, `piper-tts`, `kokoro`, `vllm`, `unsloth`, `mergekit` and `spandrel`; the Civitai public enum list; the llama.cpp server README.

All read on 2026-11-23.

| Tool | Source |
|---|---|
| Ollama | `https://github.com/ollama/ollama/blob/main/docs/import.mdx`, `https://github.com/ollama/ollama/blob/v0.34.0/docs/modelfile.mdx`, news report `https://gigazine.net/gsc_news/en/20260123-ollama-ai-image-generation/` |
| LM Studio | `https://lmstudio.ai/blog/0.4.0`, `https://lmstudio.ai/docs/app`, `https://lmstudio.ai/changelog/lmstudio` |
| Jan | `https://github.com/janhq/jan`, `https://docs.jan.ai/desktop/manage-models`, `https://www.jan.ai/changelog/2026-10-08-jan-v0.8.5` |
| llama.cpp | `https://github.com/ggml-org/llama.cpp/blob/master/docs/multimodal.md`, `https://github.com/ggml-org/llama.cpp/blob/master/tools/mtmd/README.md`, `https://github.com/ggml-org/llama.cpp/blob/master/tools/server/README.md` |
| KoboldCpp | `https://github.com/LostRuins/koboldcpp` |
| LocalAI | `https://github.com/mudler/LocalAI/blob/master/README.md`, `https://github.com/mudler/LocalAI/releases/tag/v4.8.0` |
| AnythingLLM | `https://github.com/Mintplex-Labs/anything-llm/blob/master/README.md`, `https://docs.anythingllm.com/setup/vector-database-configuration/overview`, `https://docs.anythingllm.com/desktop-assistant/introduction` |
| Open WebUI | `https://docs.openwebui.com/features/` |
| ComfyUI | `https://github.com/Comfy-Org/ComfyUI`, `https://docs.comfy.org/changelog/index` |
| AUTOMATIC1111 web UI | `https://github.com/AUTOMATIC1111/stable-diffusion-webui/wiki/Features`, `https://github.com/AUTOMATIC1111/stable-diffusion-webui/releases` |
| Forge | `https://github.com/lllyasviel/stable-diffusion-webui-forge/blob/main/README.md` |
| Forge Neo | `https://github.com/Haoming02/sd-webui-forge-classic/blob/neo/README.md` |
| InvokeAI | `https://github.com/invoke-ai/InvokeAI/blob/main/README.md`, `https://github.com/invoke-ai/InvokeAI/releases/tag/v6.13.0` |
| stable-diffusion.cpp | `https://github.com/leejet/stable-diffusion.cpp/blob/master/README.md` |
| Advisory counts and ids | OSV database queries, CISA Known Exploited Vulnerabilities feed, FIRST EPSS interface: page 08 |
