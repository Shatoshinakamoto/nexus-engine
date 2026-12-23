# Connectome-Inspired Models and JEPA World Models in NEXUS

**Status:** research and integration specification; adapter/runtime implementation is not complete.
**Date:** 2026-12-23
**Owner:** NEXUS Engine model/runtime; cross-repository execution via NEXUS P2P.
**Related:** [shared workflow/world-model contract](./cross-project-agent-workflows-and-world-models.md), [NXM v2.1 composite format](../specs/unx-composite-container-v2-1.md), [NEXUS model format](../specs/nexus-format.md), [Fourth Mode world state](../features/fourth-mode-world-state-and-software-agents.md).

## Executive decision

Treat connectome-inspired language models and JEPA/world models as **specialist model families**, not as replacements for the existing NEXUS transformer runtime or the policy/orchestration plane.

- Connectome track: reproduce small research models and compare learned structural priors against random/no-connectome baselines. Use biological connectomes for graph topology and circuit research, not as directly executable brain-model weights.
- JEPA track: begin with frozen pretrained image/video encoders and world-model predictors. Add action-conditioned planning only in deterministic, bounded simulation environments.
- Local-first: every adapter must support offline loading/inference when model files and dependencies are already present. Network discovery, federated training and remote inference are optional transports, never runtime requirements.
- Decentralized: distribute independent inference tasks and bounded training jobs through authenticated NEXUS P2P workers. Keep raw private data local by default; only explicitly approved, signed, bounded update artifacts may leave a node.
- NEXUS remains the trust boundary: predictions, latent states, graph outputs and model-generated actions are untrusted data. They never grant permissions or directly execute device actions.

## Research landscape and adoption candidates

### Connectome-inspired language and graph models

| Candidate | What exists | NEXUS use | Limits / gate |
|---|---|---|---|
| [Generational Connectome GPT](https://github.com/TuKoResearch/GenerationalConnectomes) and [ConnectomeGPT100M](https://huggingface.co/TuKoResearch/ConnectomeGPT100M) | Research implementation and pretrained ~100M GPT variants with learned, random and no-connectome conditions. | Reproduction baseline for learned structural priors, sparse/generative topology and low-data adaptation. | Small research model, not a capable general-purpose assistant. Audit remote-code loading and license before use. |
| [FlyWire/Codex](https://codex.flywire.ai/) and [Male CNS](https://male-cns.janelia.org/) | Large biological connectome datasets and graph exploration. | Dataset adapters, graph topology statistics, selected circuit extraction and small-subgraph simulation. | Structural wiring diagrams are not executable brain simulations or language-model checkpoints. Validate dataset license, version and provenance. |
| [BrainGFM](https://proceedings.iclr.cc/paper_files/paper/2026/hash/fdf5965c14708e90eba7f8f77d24ff4c-Abstract-Conference.html) | Brain graph foundation model using graph pretraining and language/graph prompts across neuroimaging datasets. | Optional brain-graph representation provider and cross-atlas transfer benchmark. | Neuroimaging/brain-graph task, not a general LLM or connectome simulator. Verify released code/checkpoints and terms. |
| [ConnectomeBench](https://github.com/jffbrwn2/ConnectomeBench) | Benchmark for LLM-assisted connectome proofreading. | Evaluation task for multimodal agents and provenance-aware scientific workflows. | Benchmark, not a model architecture. |

**License gate:** I-JEPA and JEPA-WM checkpoint collections are CC-BY-NC 4.0, while V-JEPA 2 code is MIT-majority and its individual released checkpoint cards vary (MIT/Apache-2.0 examples exist). The V-JEPA 2 checkpoint must be selected by exact model-card license. ConnectomeGPT source is Apache-2.0, but the model card/checkpoint terms still need an independent check. No weights enter a public/commercial Nexus bundle until the exact license, training-data terms and redistribution rights are recorded.\n\nThe first experiment should reproduce the learned-connectome, random-connectome and no-connectome controls on the same tokenization, data split, parameter budget and compute budget. Report language quality, data efficiency, sparsity, memory, throughput and neural/behavioral alignment separately. Do not infer biological fidelity from a graph resemblance score.

### JEPA and predictive world models

| Candidate | What exists | NEXUS use | Limits / gate |
|---|---|---|---|
| [I-JEPA](https://github.com/facebookresearch/ijepa) | Image representation/prediction research code and pretrained checkpoints. | Offline image embedding baseline and small-scale local adapter. | Original repository is archived and its LICENSE is CC-BY-NC 4.0; do not use in a commercial/distributable product without separate rights. |
| [V-JEPA / V-JEPA 2 / 2.1](https://github.com/facebookresearch/vjepa2) | Video encoders, predictors, checkpoints and action-conditioned research. | Temporal observation encoding, motion understanding and predictive latent state. | The main V-JEPA 2 code is MIT with a few Apache-2.0 files, but checkpoint licenses vary by exact Hugging Face model card (examples include MIT and Apache-2.0). Pin and audit the exact checkpoint, not just the repository. Large checkpoints and action-conditioned claims are limited to evaluated setups. |
| [JEPA-WMs](https://github.com/facebookresearch/jepa-wms) | Pretrained world models and baselines for DROID/RoboCasa, MetaWorld, Push-T and PointMaze. | First physical-planning benchmark provider for non-commercial research. | Published checkpoint collection is CC-BY-NC 4.0. Do not bundle or commercially distribute these weights. Environment-specific observation/action spaces and dependencies must be preserved. |
| [RoboJEPA](https://arxiv.org/abs/2610.10515) | Multi-embodiment robotic latent world-model research with released code/checkpoints. | Later multi-robot model comparison and scaling experiments. | Inspect code, data and checkpoint licenses and reproduce claims before integration. |
| [Lensemble](https://github.com/AbdelStark/Lensemble) | Federated action-conditioned JEPA research implementation with participant/coordinator, encoder+predictor training, update artifacts, and provenance. | Research reference for local-data federation and latent-space alignment problems. | Code Apache-2.0, docs CC-BY-4.0, data CDLA-Permissive-2.0. Its README explicitly says the live path still commits from visible participant deltas, secure sum is only a post-commit cross-check, privacy accounting is not cumulative, and deterministic noise can be reconstructed from the shared run seed. Do not treat its current path as production secure aggregation or differential privacy. |

JEPA predicts target representations in latent space rather than requiring pixel-perfect reconstruction. A JEPA encoder or predictor is not automatically a language model, planner, simulator or safe controller. A language model may consume grounded summaries or typed predictions, but must not treat a predicted latent state as verified reality.

## NEXUS architecture mapping

| Existing NEXUS component | Integration responsibility |
|---|---|
| .nexus model format | Preserve existing architecture/tensor semantics. Add a model-family descriptor only through a versioned, backward-compatible manifest extension after schema review. |
| .nxm v2.1 composite | Package model weights, encoder/predictor components, tokenizer/metadata, datasets or adapters as content-addressed components with provenance and license records. Prefer linked storage for large artifacts; preserve identity roots and signature coverage. Existing NXM universal-model plan owns the combined multimodal container; extend it additively, not with a parallel container. |
| .nxn signed profile sidecar / .nxu update overlay | Reuse the existing Neuro-Synaptic Runtime profile sidecar for opt-in gating/runtime configuration and the signed .nxu update format for separately validated model updates. Neither format currently represents a complete connectome graph or JEPA predictor; add new kinds only through the existing format plans and reserved-kind rules. |
| Neuro-Synaptic Runtime (NNSR) | Candidate sparse gating, MoE expert selection, delta reuse and ThalamusMux mechanisms may optimize eligible model components after matched-quality benchmarks. Existing gates/caches are opt-in/off by default; do not label them biological connectome execution. |
| Omnimodal Generative Efferent Cortex (OGEC) | Existing audio/speech/video generation and streaming can serve as optional output-side components around JEPA observation/prediction. Preserve the NNSR/OGEC ownership split and .nxn efferent-record contract. |
| nxm / NXM runtime loading | Route a profile to a registered specialist backend. Unknown component formats or unsupported model kinds must fail closed, not be silently ignored. |
| dbrt | Reuse its tested container, integrity, conversion lineage and supported MoE storage/execution where architecture-compatible. Do not claim DBRT natively executes arbitrary JEPA or graph networks. |
| NXDB (nexus-database) | Store versioned observations, temporal episodes, graph snapshots, embeddings, model lineage, local training manifests and verified evaluation results. Existing body_world state/transition atlas and episode/body stores are reusable persistence primitives, not neural world-model inference. Keep raw private sensor/video data local unless explicitly shared. |
| Fourth Mode / embodied-ai | Supply multimodal observation primitives, timestamps, privacy masking, state grounding and bounded action interfaces. Existing world-state primitives are not proof that a neural JEPA backend or robot controller exists. |
| NEXUS P2P | Advertise backend/device capabilities, schedule bounded inference/training jobs, transfer signed content-addressed artifacts, enforce local resource and egress policy. |
| Existing network training (NT) | Reuse .nxu signing/verification, .nxz compression, adapter generations, DP accounting, quarantine/inbox, aggregator and Sybil controls where applicable. Current network trainer/aggregator coverage is not yet a JEPA or general model-federation implementation; add a typed update adapter and model-family-specific evaluation. |
| NEXUS workflow runtime | Own job DAGs, budgets, leases, retries, event replay, approval, provenance and final verification. Model outputs do not alter these controls. |
| Desktop / model workshop | Discover, import, inspect licenses, verify artifacts, select backends, show local/remote residency and compare benchmark results truthfully. |

## Existing NEXUS work to extend (avoid parallel implementations)\n\nThe repository already has substantial related subsystems. This proposal extends them rather than introducing a competing architecture:\n\n- **NNSR:** sparse/block and expert gating, input-side reuse, ThalamusMux, signed .nxn profile-only sidecar and .nxu plasticity/update overlay. Its measured runtime optimizations remain individually opt-in and must retain their quality gates. The learned-connectome GPT experiment is a separate architecture/research model, not an alias for NNSR.\n- **OGEC:** audio/speech generation, streaming clocks, barge-in, VAE/video loop and .nxn efferent records. Pair this existing output-side capability with predictive observation/latent-state models without moving NNS ownership boundaries.\n- **Network training (NT):** existing signed update, compression, DP, adapter-generation, quarantine/inbox, aggregation and Sybil controls form a starting point for federated JEPA/connectome adapter experiments. Existing trainer coverage and model-kind support must be checked before claiming support.\n- **NXDB:** body_world stores device states and transitions with bounded graph routing; episodes and other embodied bodies offer persistence primitives. A learned world model remains a separate inference provider.\n- **DBRT:** current support covers the documented model/container and MoE paths; it is not a generic graph/JEPA execution engine.\n\nThe implementation must continue from the existing task tables and ownership splits in the NNSR, OGEC, network-training and universal-NXM plans. Do not rewrite their roadmaps or silently change their defaults.\n\n## Model profile and container contract

The proposed world-model-profile-v1 schema and example live beside this document:

- registry/schemas/world-model-profile-v1.schema.json
- registry/examples/world-model-profile-v1/jepa-video-profile.example.json

The profile describes a model; it does not execute it. It includes model family, modality, encoder/predictor roles, input/output tensor contracts, action-space metadata (when applicable), runtime requirements, artifact digests, license/provenance, and safety classification.

For NXM v2.1, package the profile as a declared component whose bytes are content-addressed and covered by the composite identity/signature policy. Do not add an unreviewed legacy header flag or reinterpret existing NXM segments. The exact component registration and loader path require a compatibility review against the current NXM directory schema and all existing readers.

## Execution profiles

### Offline single-machine

- Load only locally present model/code artifacts; no network calls, auto-downloads or remote-code execution by default.
- Verify file digests and signatures where available; pin adapter/runtime versions and record the complete environment.
- Expose a local inference interface for embeddings, latent prediction and (only in a validated environment) candidate action scoring.
- Bound video dimensions, frame count, decoded bytes, batch size, inference time, memory and output sizes.
- Keep raw observations, embeddings and training data inside the user's configured local store.

### Decentralized inference

- Each peer advertises explicit model digest, backend, modality, precision, VRAM/RAM requirements, maximum input dimensions, supported operations and policy class.
- Gateway schedules whole bounded requests or independent DAG tasks. Do not shard a single model's tensor/KV state across peers in v1.
- Worker validates tenant, job, attempt, lease, model digest, capability grant, artifact size, input scope, resource budget and local egress policy before execution.
- Use persistent authenticated channels, chunked content-addressed artifacts, checksums, deadlines, bounded retries and idempotency keys.
- Results carry model/profile digest, input digest, worker identity, timestamps, runtime/backend and evaluation/provenance metadata. Verification remains separate from execution.

### Decentralized training / federated adaptation

- Start with independent local fine-tuning or adapter training. Raw videos, images, robot trajectories and connectome source data stay local by default.
- A coordinator distributes a signed experiment specification (model digest, code digest, dataset policy, seed, hyperparameters, resource/time budget and evaluation contract).
- Workers return bounded, signed update artifacts plus metrics and provenance. Aggregators verify schema, shapes, tensor counts, finite values, norm/range limits, base-model digest, worker identity, duplicate submissions and declared license/consent.
- Treat update poisoning, sybil identities, collusion, backdoors, data leakage, gradient inversion and model extraction as explicit threats. Reputation is not a substitute for cryptographic identity or robust aggregation. Lensemble is useful for research design, but its currently documented live coordinator path is not secure aggregation/DP end-to-end; use NEXUS .nxu signing, quarantine and DP ledger as the trust foundation and independently implement/test any aggregation protocol.
- Begin with deterministic, reproducible adapter aggregation. Full parameter federated averaging, secure aggregation, differential privacy and Byzantine-robust aggregation require separate threat models and benchmark gates.
- Never merge an update into a trusted release automatically. Require held-out evaluation, regression checks, artifact signing and an auditable promotion decision.

## Safety and backdoor resistance

- Models and checkpoints are untrusted input. Never enable arbitrary trust_remote_code in production import paths.
- Use a backend allow-list, pinned dependencies, sandboxed conversion, bounded tensor dimensions/counts, finite-value checks and no-clobber atomic publication.
- Verify the complete model/component digest before loading. A checksum proves integrity against a known digest, not publisher identity; verify signatures and trust roots separately.
- Keep model-generated actions advisory. A deterministic host-side controller enforces allow-listed actions, target scope, rate/force/velocity/region limits, interlocks, watchdog, emergency stop and independent observation.
- Reject stale, out-of-order, replayed or out-of-distribution actions. Fail closed on missing sensors, clock drift, model mismatch, invalid confidence metadata or expired authorization.
- No model may access host shell, arbitrary filesystem paths, secrets, network egress or P2P identity keys.

## Performance plan

Measure on CPU-only, consumer GPU and multi-GPU hosts before advertising capabilities:
- load time, cold/warm latency, p50/p95 inference, frames/sec, embeddings/sec and batch throughput;
- peak RAM/VRAM, model/artifact size, disk read amplification and CPU utilization;
- video decode/preprocessing time separately from model compute;
- network bytes, transfer time, retry rate and remote-vs-local latency;
- predictive error in latent space plus task-level success and calibration on held-out/OOD environments;
- decentralized training wall time, bytes transferred, update variance, aggregation cost and quality vs local-only baselines.

Use asynchronous bounded queues, backpressure, persistent peer connections, pinned/quantized encoders where fidelity permits, batch compatible requests and cache immutable model artifacts by digest. Do not optimize latency by weakening verification or policy checks.

## Phased implementation and acceptance

1. **Research reproducibility:** pin repositories, commits, model cards, dataset versions, licenses and hashes; reproduce ConnectomeGPT controls and one frozen I-JEPA/V-JEPA inference baseline.
2. **Profile contract:** validate the JSON Schema and example in CI; add Rust typed profile parsing, unknown-field rejection, digest and bounds checks.
3. **Offline adapter:** one JEPA encoder adapter and one connectome model adapter, with no network or remote code path; run CPU smoke tests and optional GPU tests.
4. **NXM/NXDB integration:** package profiles/weights as NXM components; index observations/episodes/lineage in NXDB; add round-trip and tamper tests.
5. **P2P inference:** capability advertisement, whole-request dispatch, worker-local policy and artifact verification; Docker and multi-host tests.
6. **Federated experiments:** local-only data, signed experiment manifests, bounded adapter updates, poison/replay tests and independent held-out evaluation.
7. **Embodied control:** only after simulator benchmarks pass; deterministic safety controller and hardware interlocks remain outside the model.

A phase is complete only with reproducible test output, exact code/model/data digests, hardware description and failure cases. Research proposals and mock integrations remain explicitly marked as such.
